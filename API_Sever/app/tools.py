"""Công cụ nhỏ: python -m app.tools gen-kek | gen-admin-key"""
import base64
import secrets
import sys


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "gen-kek":
        print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
    elif cmd == "gen-admin-key":
        print(secrets.token_urlsafe(32))
    else:
        print("Dùng: python -m app.tools gen-kek | gen-admin-key")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
