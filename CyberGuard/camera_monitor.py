import subprocess
from datetime import datetime

from database import initialize_database, add_event


def log_camera_alert(process_name, message, risk_level="HIGH"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    add_event(
        timestamp=timestamp,
        event_type="CAMERA_ACCESS",
        file_path=process_name,
        risk_level=risk_level,
        message=message
    )

    print()
    print("🚨 CAMERA PRIVACY ALERT 🚨")
    print(f"Process: {process_name}")
    print(f"Risk: {risk_level}")
    print(f"Message: {message}")
    print()


def check_camera_privacy_registry():
    """
    Checks Windows camera privacy settings.

    This does NOT turn on the camera,
    capture video, or record anything.
    """

    command = [
        "reg",
        "query",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5
        )

        print("📷 CyberGuard Camera Privacy Monitor")
        print("------------------------------------")

        if result.returncode == 0:
            print("Windows webcam privacy information found.")
            print(result.stdout)
        else:
            print("Could not read Windows webcam privacy information.")

    except Exception as error:
        print(f"Camera privacy check failed: {error}")


if __name__ == "__main__":
    initialize_database()
    check_camera_privacy_registry()