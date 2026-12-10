
import hashlib
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_FILE = os.path.join(BASE_DIR, "dataset", "deauth_evidence.csv")
HASH_FILE = os.path.join(BASE_DIR, "results", "evidence_sha256.txt")

def calculate_sha256(path):
    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        for block in iter(lambda: file.read(4096), b""):
            sha256.update(block)

    return sha256.hexdigest()

if not os.path.exists(CSV_FILE):
    raise FileNotFoundError("CSV evidence file does not exist.")

current_hash = calculate_sha256(CSV_FILE)

if not os.path.exists(HASH_FILE):
    with open(HASH_FILE, "w", encoding="utf-8") as file:
        file.write(current_hash + "  deauth_evidence.csv\n")

    print("Original evidence hash created:")
    print(current_hash)

else:
    with open(HASH_FILE, "r", encoding="utf-8") as file:
        saved_hash = file.read().split()[0]

    print("Saved hash:  ", saved_hash)
    print("Current hash:", current_hash)

    if saved_hash == current_hash:
        print("INTEGRITY CHECK PASSED")
    else:
        print("INTEGRITY CHECK FAILED")
        print("The CSV has changed since the saved hash was created.")