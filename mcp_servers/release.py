import re
import sys

from mcp_servers.action_mcp import release


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not re.fullmatch(r"[0-9a-f]{1,32}", argv[1]) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", argv[2]):
        print("사용법: sudo python -m mcp_servers.release <action_id> <해제한 사람>")
        return 2
    try:
        a = release(argv[1], f"{argv[2]} (웹)")
    except ValueError as e:
        print(e)
        return 1
    print(f"결과: {a['status']}")
    return 0 if a["status"] == "released" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
