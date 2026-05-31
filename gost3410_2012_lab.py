from __future__ import annotations

import argparse
import json
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]

@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    q: int
    gx: int
    gy: int

    @property
    def G(self) -> Tuple[int, int]:
        return self.gx, self.gy

    @property
    def size(self) -> int:
        return (self.q.bit_length() + 7) // 8


CURVE = Curve(
    name="GOST-R-34.10-2012-test-256",
    p=int("8000000000000000000000000000000000000000000000000000000000000431", 16),
    a=0x7,
    b=int("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
    q=int("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16),
    gx=0x2,
    gy=int("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16),
)


def parse_int(value: object) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise ValueError("число должно быть задано как int или строка")
    value = value.strip()
    if value.lower().startswith("0x"):
        return int(value, 16)
    return int(value, 10)


def int_to_hex(value: int) -> str:
    return "0x" + format(value, "x")


def mod_inverse(x: int, m: int) -> int:
    x %= m
    if x == 0:
        raise ZeroDivisionError("у нуля нет обратного элемента")

    old_r, r = m, x
    old_s, s = 0, 1

    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s

    if old_r != 1:
        raise ValueError("обратный элемент не существует")

    return old_s % m


def is_on_curve(point: Point, curve: Curve = CURVE) -> bool:
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


def point_add(P: Point, Q: Point, curve: Curve = CURVE) -> Point:
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q
    p = curve.p

    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:
        lam = ((3 * x1 * x1 + curve.a) * mod_inverse(2 * y1, p)) % p
    else:
        lam = ((y2 - y1) * mod_inverse(x2 - x1, p)) % p

    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return x3, y3


def scalar_mul(k: int, P: Point, curve: Curve = CURVE) -> Point:
    if k % curve.q == 0 or P is None:
        return None
    if k < 0:
        x, y = P
        return scalar_mul(-k, (x, (-y) % curve.p), curve)

    result: Point = None
    addend: Point = P

    while k:
        if k & 1:
            result = point_add(result, addend, curve)
        addend = point_add(addend, addend, curve)
        k >>= 1

    return result


def streebog256_digest(data: bytes) -> bytes:
    try:
        from gostcrypto import gosthash
    except ImportError as exc:
        raise RuntimeError(
            "Не установлен модуль gostcrypto"
        ) from exc

    h = gosthash.new("streebog256")
    h.update(data)
    return bytes(h.digest())


def e_from_message(data: bytes, curve: Curve = CURVE) -> int:
    digest = streebog256_digest(data)
    alpha = int.from_bytes(digest, byteorder="big")
    e = alpha % curve.q
    return e if e != 0 else 1


def generate_keypair(curve: Curve = CURVE) -> Tuple[int, Tuple[int, int]]:
    d = secrets.randbelow(curve.q - 1) + 1
    Q = scalar_mul(d, curve.G, curve)
    if Q is None or not is_on_curve(Q, curve):
        raise RuntimeError("ошибка генерации открытого ключа")
    return d, Q


def sign_data(data: bytes, d: int, curve: Curve = CURVE) -> Tuple[int, int]:
    if not (0 < d < curve.q):
        raise ValueError("закрытый ключ d должен удовлетворять условию 0 < d < q")

    e = e_from_message(data, curve)

    while True:
        k = secrets.randbelow(curve.q - 1) + 1
        C = scalar_mul(k, curve.G, curve)
        if C is None:
            continue

        r = C[0] % curve.q
        if r == 0:
            continue

        s = (r * d + k * e) % curve.q
        if s == 0:
            continue

        return r, s


def verify_data(data: bytes, signature: Tuple[int, int], Q: Tuple[int, int], curve: Curve = CURVE) -> bool:
    r, s = signature

    if not is_on_curve(Q, curve):
        return False
    if not (0 < r < curve.q and 0 < s < curve.q):
        return False

    e = e_from_message(data, curve)
    v = mod_inverse(e, curve.q)
    z1 = (s * v) % curve.q
    z2 = (-r * v) % curve.q

    C = point_add(scalar_mul(z1, curve.G, curve), scalar_mul(z2, Q, curve), curve)
    if C is None:
        return False

    R = C[0] % curve.q
    return R == r


def encode_signature(signature: Tuple[int, int], curve: Curve = CURVE) -> str:
    r, s = signature
    return r.to_bytes(curve.size, "big").hex() + s.to_bytes(curve.size, "big").hex()


def decode_signature(raw: bytes, curve: Curve = CURVE) -> Tuple[int, int]:
    n = curve.size
    stripped = b"".join(raw.split())

    if stripped.startswith(b"{"):
        obj = json.loads(raw.decode("utf-8"))
        return parse_int(obj["r"]), parse_int(obj["s"])

    if len(stripped) == 2 * n:
        sig_bytes = stripped
    else:
        try:
            text = stripped.decode("ascii")
            sig_bytes = bytes.fromhex(text)
        except Exception as exc:
            raise ValueError("файл подписи должен содержать hex r||s или 64 бинарных байта") from exc

    if len(sig_bytes) != 2 * n:
        raise ValueError(f"некорректная длина подписи: ожидалось {2 * n} байта")

    r = int.from_bytes(sig_bytes[:n], "big")
    s = int.from_bytes(sig_bytes[n:], "big")
    return r, s


def save_private_key(path: Path, d: int) -> None:
    obj = {
        "algorithm": "GOST R 34.10-2012",
        "curve": CURVE.name,
        "d": int_to_hex(d),
    }
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def save_public_key(path: Path, Q: Tuple[int, int]) -> None:
    obj = {
        "algorithm": "GOST R 34.10-2012",
        "curve": CURVE.name,
        "x": int_to_hex(Q[0]),
        "y": int_to_hex(Q[1]),
    }
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def load_private_key(path: Path) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    d = parse_int(obj["d"])
    if not (0 < d < CURVE.q):
        raise ValueError("некорректный закрытый ключ: требуется 0 < d < q")
    return d


def load_public_key(path: Path) -> Tuple[int, int]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    Q = parse_int(obj["x"]), parse_int(obj["y"])
    if not is_on_curve(Q, CURVE):
        raise ValueError("открытый ключ не принадлежит выбранной эллиптической кривой")
    return Q


def cmd_keygen(args: argparse.Namespace) -> None:
    d, Q = generate_keypair(CURVE)
    save_private_key(Path(args.private), d)
    save_public_key(Path(args.public), Q)
    print("Ключевая пара сгенерирована.")
    print(f"Закрытый ключ: {args.private}")
    print(f"Открытый ключ: {args.public}")


def cmd_sign(args: argparse.Namespace) -> None:
    data = Path(args.file).read_bytes()
    d = load_private_key(Path(args.private))
    signature = sign_data(data, d, CURVE)
    Path(args.signature).write_text(encode_signature(signature, CURVE) + "\n", encoding="ascii")
    print("Подпись сформирована.")
    print(f"Файл подписи: {args.signature}")


def cmd_verify(args: argparse.Namespace) -> None:
    data = Path(args.file).read_bytes()
    Q = load_public_key(Path(args.public))
    signature = decode_signature(Path(args.signature).read_bytes(), CURVE)
    ok = verify_data(data, signature, Q, CURVE)
    if ok:
        print("Подпись верна.")
        sys.exit(0)
    print("Подпись неверна.")
    sys.exit(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="реализация ЭЦП ГОСТ Р 34.10-2012"
    )
    subparsers = parser.add_subparsers(dest="command")

    p_keygen = subparsers.add_parser("keygen", help="сгенерировать ключевую пару")
    p_keygen.add_argument("--private", required=True, help="куда сохранить закрытый ключ JSON")
    p_keygen.add_argument("--public", required=True, help="куда сохранить открытый ключ JSON")
    p_keygen.set_defaults(func=cmd_keygen)

    p_sign = subparsers.add_parser("sign", help="сформировать подпись файла")
    p_sign.add_argument("--file", required=True, help="файл сообщения")
    p_sign.add_argument("--private", required=True, help="файл закрытого ключа JSON")
    p_sign.add_argument("--signature", required=True, help="куда сохранить подпись")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = subparsers.add_parser("verify", help="проверить подпись файла")
    p_verify.add_argument("--file", required=True, help="файл сообщения")
    p_verify.add_argument("--public", required=True, help="файл открытого ключа JSON")
    p_verify.add_argument("--signature", required=True, help="файл подписи")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: Optional[list[str]] = None) -> None:
    if argv is None:
        argv = sys.argv[1:]

    parser = build_parser()

    if not argv:
        parser.print_help()
        sys.exit(2)

    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        sys.exit(2)
