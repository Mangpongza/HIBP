import hashlib    # ใช้ SHA-1 hash รหัสผ่าน
import sys        # อ่าน argument จาก command line
import urllib.request, urllib.error  # HTTP GET ไป HIBP API
import json       # อ่าน/เขียน cache ไฟล์
import os         # จัดการ path

HIBP_API = "https://api.pwnedpasswords.com/range/"
NORD_URL = "https://nordpass.com/next/top-200-most-common-passwords/all.json"
CACHE_FILE = os.path.join(os.path.dirname(__file__), "worst200_cache.json")

# แปลง string → SHA-1 hex uppercase (HIBP ใช้ uppercase)
def sha1_hex(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8")).hexdigest().upper()

# เช็ค HIBP แบบ K-anonymity: ส่ง hash prefix 5 ตัว → รับ suffix ทั้งหมด → เทียบที่เครื่อง
# return: จำนวนครั้งที่เจอ, -1 ถ้าเชื่อมต่อ API ไม่ได้
def check_hibp(password: str) -> int:
    digest = sha1_hex(password)
    prefix = digest[:5]
    suffix = digest[5:]
    url = HIBP_API + prefix
    req = urllib.request.Request(url, headers={"User-Agent": "chkhibp-python"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.URLError:
        return -1
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(":")
        if len(parts) != 2:
            continue
        if parts[0] == suffix:
            return int(parts[1])
    return 0

# ดึง Top 200 worst passwords จาก NordPass API → cache ไว้ใน json
# ถ้า API ถึงไม่ได้ให้ใช้ cache เดิม ถ้าไม่มี cache → คืน set ว่าง
def fetch_worst200() -> set:
    try:
        req = urllib.request.Request(NORD_URL, headers={"User-Agent": "chkhibp-python"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        passwords = {entry["Password"] for entry in data}
        with open(CACHE_FILE, "w") as f:
            json.dump(list(passwords), f)
        return passwords
    except Exception:
        if os.path.exists(CACHE_FILE):
            with open(CACHE_FILE) as f:
                return set(json.load(f))
        return set()

# แสดง help / usage
def show_help():
    print("chkhibp — Check password against Have I Been Pwned (HIBP) v3")
    print()
    print("Usage:")
    print("  chkhibp <password>           Quick check (found / not found)")
    print("  chkhibp <password> /v        Verbose — show breach count + worst-200 flag")
    print("  chkhibp /?                   Show this help")
    print()
    print("How it works (K-anonymity):")
    print("  1. SHA-1 hash of the password")
    print("  2. Send first 5 hex chars of hash to HIBP API")
    print("  3. HIBP returns all matching hash suffixes + counts")
    print("  4. Compare locally — your full password NEVER leaves your machine")
    print()
    print("Bonus: also checks against NordPass 2025 Top 200 worst passwords list")
    print("       (fetched live from nordpass.com API, cached locally)")
    print()

# จัดการ argument, เรียก check_hibp() และ worst200, แสดงผล
def main():
    args = [a for a in sys.argv[1:] if a]
    verbose = False

    if not args or "/?" in args or "-?" in args or "--help" in args:
        show_help()
        return

    if "/v" in args or "-v" in args or "--verbose" in args:
        verbose = True
        args = [a for a in args if a not in ("/v", "-v", "--verbose")]

    if not args:
        print("ERROR: No password provided.")
        print("Usage: chkhibp <password> [/v]")
        sys.exit(1)

    password = args[0]

    if verbose:
        worst200 = fetch_worst200()

    count = check_hibp(password)

    if count < 0:
        print("ERROR: Could not reach HIBP API. Check your internet connection.")
        sys.exit(1)

    if count == 0:
        print("It is NOT found in the dictionary.")
        return

    print("It is FOUND in the dictionary.")

    if verbose:
        print(f"It has been seen {count:,} times.")
        if password in worst200:
            print("Most horribly, it is one of the worst 200 passwords.")

# จุดเริ่มต้น — เรียก main()
if __name__ == "__main__":
    main()
