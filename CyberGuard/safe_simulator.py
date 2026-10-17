from pathlib import Path
import time


TEST_FOLDER = (
    Path(__file__).parent
    / "demo_environment"
    / "test_files"
)


def simulate_file_activity():

    TEST_FOLDER.mkdir(parents=True, exist_ok=True)

    created_files = []

    print()
    print("🧪 CyberGuard Safe File Simulation")
    print("----------------------------------")
    print(f"Test folder: {TEST_FOLDER}")
    print()

    # Create harmless test files
    for i in range(15):

        file_path = TEST_FOLDER / f"simulation_{i}.txt"

        file_path.write_text(
            f"CyberGuard safe simulation file {i}"
        )

        created_files.append(file_path)

        print(f"Created: {file_path.name}")

        time.sleep(0.1)

    print()
    print("✅ Simulation activity completed.")

    # Give the file monitor time to process the events
    print("⏳ Waiting for CyberGuard to record the activity...")
    time.sleep(3)

    # Clean up only the files created by this simulation
    print("🧹 Cleaning up simulation files...")

    for file_path in created_files:

        if file_path.exists():
            file_path.unlink()

    print("✅ Cleanup completed.")
    print("No files outside the simulation were touched.")
    print()


if __name__ == "__main__":
    simulate_file_activity()