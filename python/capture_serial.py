
import csv
import os
import time
from datetime import datetime, timezone

import serial
from serial.tools import list_ports

# ESP32 COM port
SERIAL_PORT = "COM7"

BAUD_RATE = 115200

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_DIR = os.path.join(BASE_DIR, "dataset")

CSV_FILE = os.path.join(DATASET_DIR, "deauth_evidence.csv")
LOG_FILE = os.path.join(DATASET_DIR, "serial_log.txt")

os.makedirs(DATASET_DIR, exist_ok=True)

CSV_HEADER = [
    "captured_at_utc",
    "device_uptime_ms",
    "source_mac",
    "destination_mac",
    "bssid",
    "reason_code",
    "rssi_dbm"
]

print("Available serial ports:")
for port in list_ports.comports():
    print(f"  {port.device} - {port.description}")

print()
print(f"Connecting to {SERIAL_PORT} at {BAUD_RATE} baud...")

try:
    with serial.Serial(
        SERIAL_PORT,
        BAUD_RATE,
        timeout=1
    ) as ser:

        # Opening the port may reset the ESP32.
        time.sleep(2)
        ser.reset_input_buffer()

        print("CONNECTED SUCCESSFULLY")
        print("Waiting for ESP32 messages...")
        print("Press Ctrl+C to stop collection.")
        print()

        with open(
            CSV_FILE,
            "w",
            newline="",
            encoding="utf-8"
        ) as csv_file, open(
            LOG_FILE,
            "w",
            encoding="utf-8"
        ) as log_file:

            writer = csv.writer(csv_file)
            writer.writerow(CSV_HEADER)
            csv_file.flush()

            while True:
                raw = ser.readline()

                if not raw:
                    continue

                line = raw.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

                if not line:
                    continue

                print(line)
                log_file.write(line + "\n")
                log_file.flush()

                if line.startswith("DEAUTH,"):
                    parts = line.split(",")

                    # Expected:
                    # DEAUTH,uptime,source,destination,bssid,reason,rssi
                    if len(parts) == 7:
                        timestamp = datetime.now(
                            timezone.utc
                        ).isoformat(timespec="seconds")

                        row = [timestamp] + parts[1:]

                        writer.writerow(row)
                        csv_file.flush()

                        print("SAVED DEAUTH EVENT TO CSV")

except serial.SerialException as error:
    print("SERIAL CONNECTION ERROR:")
    print(error)
    print("Check the COM port and close Arduino Serial Monitor.")

except KeyboardInterrupt:
    print("\nCollection stopped by user.")

print("Collector finished.")
