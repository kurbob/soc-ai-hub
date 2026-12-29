import hmac
import json
import struct
import base64
import hashlib
import secrets
import ipaddress
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa


# --- Base64URL helpers ---

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("Expected base64url string")
    clean = s.strip()
    pad = "=" * ((4 - len(clean) % 4) % 4)
    return base64.urlsafe_b64decode((clean + pad).encode("ascii"))


def generate_challenge() -> str:
    return b64url_encode(secrets.token_bytes(32))


# --- Minimal RFC 8949 CBOR Decoder (for WebAuthn attestationObject & COSE_Key) ---

def _cbor_read_arg(data: bytes, offset: int, ai: int) -> Tuple[int, int]:
    if ai < 24:
        return ai, offset
    if ai == 24:
        if offset + 1 > len(data):
            raise ValueError("Truncated CBOR uint8")
        return data[offset], offset + 1
    if ai == 25:
        if offset + 2 > len(data):
            raise ValueError("Truncated CBOR uint16")
        return struct.unpack_from(">H", data, offset)[0], offset + 2
    if ai == 26:
        if offset + 4 > len(data):
            raise ValueError("Truncated CBOR uint32")
        return struct.unpack_from(">I", data, offset)[0], offset + 4
    if ai == 27:
        if offset + 8 > len(data):
            raise ValueError("Truncated CBOR uint64")
        return struct.unpack_from(">Q", data, offset)[0], offset + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def cbor_decode_one(data: bytes, offset: int = 0) -> Tuple[Any, int]:
    if offset >= len(data):
        raise ValueError("Unexpected end of CBOR data")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:
        return _cbor_read_arg(data, offset, ai)

    if major == 1:
        n, offset = _cbor_read_arg(data, offset, ai)
        return -1 - n, offset

    if major == 2:
        if ai == 31:
            chunks = []
            while offset < len(data) and data[offset] != 0xFF:
                part, offset = cbor_decode_one(data, offset)
                if not isinstance(part, (bytes, bytearray)):
                    raise ValueError("Invalid indefinite CBOR byte string")
                chunks.append(bytes(part))
            if offset >= len(data):
                raise ValueError("Unterminated indefinite CBOR byte string")
            return b"".join(chunks), offset + 1
        length, offset = _cbor_read_arg(data, offset, ai)
        if offset + length > len(data):
            raise ValueError("Truncated CBOR byte string")
        return data[offset : offset + length], offset + length

    if major == 3:
        if ai == 31:
            chunks = []
            while offset < len(data) and data[offset] != 0xFF:
                part, offset = cbor_decode_one(data, offset)
                if not isinstance(part, str):
                    raise ValueError("Invalid indefinite CBOR text string")
                chunks.append(part)
            if offset >= len(data):
                raise ValueError("Unterminated indefinite CBOR text string")
            return "".join(chunks), offset + 1
        length, offset = _cbor_read_arg(data, offset, ai)
        if offset + length > len(data):
            raise ValueError("Truncated CBOR text string")
        return data[offset : offset + length].decode("utf-8"), offset + length

    if major == 4:
        if ai == 31:
            arr = []
            while offset < len(data) and data[offset] != 0xFF:
                item, offset = cbor_decode_one(data, offset)
                arr.append(item)
            if offset >= len(data):
                raise ValueError("Unterminated indefinite CBOR array")
            return arr, offset + 1
        length, offset = _cbor_read_arg(data, offset, ai)
        arr = []
        for _ in range(length):
            item, offset = cbor_decode_one(data, offset)
            arr.append(item)
        return arr, offset

    if major == 5:
        if ai == 31:
            mp = {}
            while offset < len(data) and data[offset] != 0xFF:
                k, offset = cbor_decode_one(data, offset)
                v, offset = cbor_decode_one(data, offset)
                mp[k] = v
            if offset >= len(data):
                raise ValueError("Unterminated indefinite CBOR map")
            return mp, offset + 1
        length, offset = _cbor_read_arg(data, offset, ai)
        mp = {}
        for _ in range(length):
            k, offset = cbor_decode_one(data, offset)
            v, offset = cbor_decode_one(data, offset)
            mp[k] = v
        return mp, offset

    if major == 6:
        _, offset = _cbor_read_arg(data, offset, ai)
        return cbor_decode_one(data, offset)

    if major == 7:
        if ai == 20:
            return False, offset
        if ai == 21:
            return True, offset
        if ai in (22, 23):
            return None, offset
        if ai == 24:
            if offset + 1 > len(data):
                raise ValueError("Truncated CBOR simple value")
            return data[offset], offset + 1
        if ai == 25:
            if offset + 2 > len(data):
                raise ValueError("Truncated CBOR float16")
            return struct.unpack_from(">e", data, offset)[0], offset + 2
        if ai == 26:
            if offset + 4 > len(data):
                raise ValueError("Truncated CBOR float32")
            return struct.unpack_from(">f", data, offset)[0], offset + 4
        if ai == 27:
            if offset + 8 > len(data):
                raise ValueError("Truncated CBOR float64")
            return struct.unpack_from(">d", data, offset)[0], offset + 8
        return ai, offset

    raise ValueError(f"Unsupported CBOR major type: {major}")


def cbor_decode(data: bytes) -> Any:
    val, _ = cbor_decode_one(data, 0)
    return val


# --- COSE Key & Signature Helpers ---

COSE_ALG_ES256 = -7
COSE_ALG_EDDSA = -8
COSE_ALG_RS256 = -257


def cose_key_to_public_key_pem(cose: Dict[Any, Any]) -> Tuple[str, int]:
    if not isinstance(cose, dict):
        raise ValueError("COSE public key must be a CBOR map")
    kty = cose.get(1)
    alg = cose.get(3)

    if kty == 2:
        crv = cose.get(-1)
        x_bytes = cose.get(-2)
        y_bytes = cose.get(-3)
        if crv != 1:
            raise ValueError(f"Неподдерживаемая эллиптическая кривая COSE crv={crv} (поддерживается P-256)")
        if not isinstance(x_bytes, bytes) or not isinstance(y_bytes, bytes):
            raise ValueError("Отсутствуют координаты x/y в EC2 ключе")
        x = int.from_bytes(x_bytes, "big")
        y = int.from_bytes(y_bytes, "big")
        pub_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        final_alg = int(alg) if alg is not None else COSE_ALG_ES256
        if final_alg != COSE_ALG_ES256:
            raise ValueError(f"Неподдерживаемый алгоритм EC2 alg={final_alg}")

    elif kty == 3:
        n_bytes = cose.get(-1)
        e_bytes = cose.get(-2)
        if not isinstance(n_bytes, bytes) or not isinstance(e_bytes, bytes):
            raise ValueError("Отсутствуют параметры n/e в RSA ключе")
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        pub_key = rsa.RSAPublicNumbers(e, n).public_key()
        final_alg = int(alg) if alg is not None else COSE_ALG_RS256
        if final_alg != COSE_ALG_RS256:
            raise ValueError(f"Неподдерживаемый алгоритм RSA alg={final_alg}")

    elif kty == 1:
        crv = cose.get(-1)
        x_bytes = cose.get(-2)
        if crv != 6:
            raise ValueError(f"Неподдерживаемая кривая OKP crv={crv} (поддерживается Ed25519)")
        if not isinstance(x_bytes, bytes) or len(x_bytes) != 32:
            raise ValueError("Некорректная длина Ed25519 ключа")
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(x_bytes)
        final_alg = COSE_ALG_EDDSA

    else:
        raise ValueError(f"Неподдерживаемый тип ключа COSE kty={kty}")

    pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return pem, final_alg


def _verify_cose_signature(public_key_pem: str, alg: int, message: bytes, signature: bytes) -> None:
    pub_key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
    if alg == COSE_ALG_ES256 and isinstance(pub_key, ec.EllipticCurvePublicKey):
        pub_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    elif alg == COSE_ALG_RS256 and isinstance(pub_key, rsa.RSAPublicKey):
        pub_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    elif alg == COSE_ALG_EDDSA and isinstance(pub_key, ed25519.Ed25519PublicKey):
        pub_key.verify(signature, message)
    else:
        raise ValueError(f"Несовместимая пара типа ключа и алгоритма alg={alg}")


# --- RP ID & Origin Resolution ---

def is_ip_address(host: str) -> bool:
    clean = host.strip().strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _strip_port(host_or_netloc: str) -> str:
    h = (host_or_netloc or "").strip()
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h
    if ":" in h:
        return h.rsplit(":", 1)[0]
    return h


def resolve_rp_and_origin(
    origin_header: str,
    forwarded_host: str,
    host_header: str,
    forwarded_proto: str,
    url_scheme: str,
    configured_rp_id: str = "",
) -> Tuple[str, str]:
    raw_host = (forwarded_host or host_header or "").split(",")[0].strip()
    proto = (forwarded_proto or url_scheme or "https").split(",")[0].strip().lower()

    if origin_header:
        parsed = urllib.parse.urlparse(origin_header.strip())
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("Некорректный заголовок Origin")
        origin = f"{parsed.scheme}://{parsed.netloc}"
        origin_hostname = (parsed.hostname or "").lower()
    else:
        if not raw_host:
            raise ValueError("Не удалось определить адрес сервера (Origin / Host)")
        origin = f"{proto}://{raw_host}"
        origin_hostname = _strip_port(raw_host).lower()

    if configured_rp_id and configured_rp_id.strip():
        rp_id = _strip_port(configured_rp_id.strip()).lower()
    else:
        rp_id = origin_hostname

    if not rp_id:
        raise ValueError("Не удалось определить RP ID (домен) для WebAuthn")

    if is_ip_address(rp_id):
        raise ValueError(
            f"Вход по отпечатку (WebAuthn) не поддерживается браузерами по голому IP-адресу ({rp_id}). "
            "Откройте портал по доменному имени (например, https://soc.company.local:8443) "
            "или укажите RP ID в разделе «Настройки → Общие настройки»."
        )

    if origin_hostname != rp_id and not origin_hostname.endswith("." + rp_id):
        raise ValueError(
            f"Домен запроса ({origin_hostname}) не совпадает с RP ID ({rp_id}). "
            "Проверьте параметр «RP ID (домен для WebAuthn)» в общих настройках."
        )

    parsed_origin = urllib.parse.urlparse(origin)
    if parsed_origin.scheme != "https" and origin_hostname != "localhost":
        raise ValueError("Для входа по отпечатку (WebAuthn) требуется защищённое соединение HTTPS")

    return rp_id, origin


# --- Authenticator Data & WebAuthn Verification ---

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40


def _verify_client_data(
    client_data_b64: str,
    expected_type: str,
    expected_challenge_b64: str,
    expected_origin: str,
) -> Tuple[bytes, Dict[str, Any]]:
    client_data_bytes = b64url_decode(client_data_b64)
    try:
        cd = json.loads(client_data_bytes.decode("utf-8"))
    except Exception:
        raise ValueError("Некорректный формат clientDataJSON")

    if cd.get("type") != expected_type:
        raise ValueError(f"Неверный тип WebAuthn ответа: {cd.get('type')} (ожидался {expected_type})")

    got_challenge = str(cd.get("challenge") or "")
    if not hmac.compare_digest(got_challenge, expected_challenge_b64):
        raise ValueError("Challenge не совпадает или устарел")

    got_origin = str(cd.get("origin") or "").rstrip("/")
    if got_origin.lower() != expected_origin.rstrip("/").lower():
        raise ValueError(f"Недопустимый Origin: {got_origin} (ожидался {expected_origin})")

    return client_data_bytes, cd


def verify_registration_response(
    credential: Dict[str, Any],
    expected_challenge_b64: str,
    expected_origin: str,
    expected_rp_id: str,
    require_uv: bool = True,
) -> Dict[str, Any]:
    resp = credential.get("response") or {}
    cd_b64 = resp.get("clientDataJSON") or ""
    att_b64 = resp.get("attestationObject") or ""
    if not cd_b64 or not att_b64:
        raise ValueError("Отсутствуют обязательные поля clientDataJSON / attestationObject")

    _verify_client_data(cd_b64, "webauthn.create", expected_challenge_b64, expected_origin)

    att_obj = cbor_decode(b64url_decode(att_b64))
    if not isinstance(att_obj, dict) or "authData" not in att_obj:
        raise ValueError("Некорректный attestationObject")

    auth_data = att_obj["authData"]
    if not isinstance(auth_data, (bytes, bytearray)) or len(auth_data) < 55:
        raise ValueError("Слишком короткий authData при регистрации")
    auth_data = bytes(auth_data)

    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_rp_hash):
        raise ValueError("RP ID hash в ответе устройства не совпадает с доменом сервера")

    flags = auth_data[32]
    if not (flags & FLAG_UP):
        raise ValueError("Устройство не подтвердило присутствие пользователя (UP=0)")
    if require_uv and not (flags & FLAG_UV):
        raise ValueError("Устройство не выполнило биометрическую проверку или ввод PIN (UV=0)")
    if not (flags & FLAG_AT):
        raise ValueError("В authData отсутствуют данные созданного ключа (AT=0)")

    sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    aaguid_hex = auth_data[37:53].hex()
    cred_id_len = struct.unpack_from(">H", auth_data, 53)[0]
    cred_id_end = 55 + cred_id_len
    if cred_id_end > len(auth_data):
        raise ValueError("Некорректная длина credentialId в authData")

    cred_id_bytes = auth_data[55:cred_id_end]
    cose_key, _ = cbor_decode_one(auth_data, cred_id_end)
    public_key_pem, alg = cose_key_to_public_key_pem(cose_key)

    cred_id_b64 = b64url_encode(cred_id_bytes)
    transports = resp.get("transports")
    if not isinstance(transports, list):
        transports = []
    transports = [str(t) for t in transports[:8]]

    return {
        "credential_id": cred_id_b64,
        "public_key_pem": public_key_pem,
        "alg": alg,
        "sign_count": int(sign_count),
        "aaguid": aaguid_hex,
        "transports": transports,
        "backup_eligible": bool(flags & FLAG_BE),
        "backup_state": bool(flags & FLAG_BS),
    }


def verify_authentication_response(
    credential: Dict[str, Any],
    expected_challenge_b64: str,
    expected_origin: str,
    expected_rp_id: str,
    stored_public_key_pem: str,
    stored_alg: int,
    stored_sign_count: int,
    require_uv: bool = True,
) -> Dict[str, Any]:
    resp = credential.get("response") or {}
    cd_b64 = resp.get("clientDataJSON") or ""
    auth_b64 = resp.get("authenticatorData") or ""
    sig_b64 = resp.get("signature") or ""
    if not cd_b64 or not auth_b64 or not sig_b64:
        raise ValueError("Отсутствуют обязательные поля authenticatorData / clientDataJSON / signature")

    client_data_bytes, _ = _verify_client_data(
        cd_b64, "webauthn.get", expected_challenge_b64, expected_origin
    )

    auth_data = b64url_decode(auth_b64)
    if len(auth_data) < 37:
        raise ValueError("Слишком короткий authenticatorData при входе")

    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_rp_hash):
        raise ValueError("RP ID hash не совпадает с доменом сервера")

    flags = auth_data[32]
    if not (flags & FLAG_UP):
        raise ValueError("Устройство не подтвердило присутствие пользователя (UP=0)")
    if require_uv and not (flags & FLAG_UV):
        raise ValueError("Не выполнена биометрическая проверка / PIN (UV=0)")

    new_sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    if (stored_sign_count > 0 or new_sign_count > 0) and new_sign_count <= stored_sign_count:
        raise ValueError("Обнаружена аномалия счетчика подписей ключа (signCount replay)")

    signature = b64url_decode(sig_b64)
    signed_data = auth_data + hashlib.sha256(client_data_bytes).digest()
    try:
        _verify_cose_signature(stored_public_key_pem, stored_alg, signed_data, signature)
    except InvalidSignature:
        raise ValueError("Недействительная криптографическая подпись ключа")

    return {"new_sign_count": int(new_sign_count)}
