"""Backward-compatible entry point for read-only camera/microphone permission checks."""

from database import initialize_database
from system_monitor import check_privacy_permissions


def check_camera_privacy_registry():
    """Return permission settings only; never detect device use or capture media."""
    return check_privacy_permissions()


def log_camera_alert(process_name, message, risk_level="HIGH"):
    """Deprecated: permission status alone is not evidence of camera use."""
    raise RuntimeError("Camera use alerts are not supported; permission settings do not show active device use.")


if __name__ == "__main__":
    initialize_database()
    print(check_camera_privacy_registry())
