import shutil
from pathlib import Path
import random
import time
import os

from src.config import (
    MONITORED_FOLDER,
    TEST_DIRECTORIES,
)

NUMBER_OF_TEST_FILES = 50
OPERATION_DELAY = 0.02 


class AttackSimulator:

    def __init__(self):

        self.folder = MONITORED_FOLDER

        self.folder.mkdir(exist_ok=True)

    # --------------------------------------------------
    # Menu
    # --------------------------------------------------

    def run(self):

        while True:

            print("\n" + "=" * 40)
            print(" Attack Simulator")
            print("=" * 40)

            print("1. Normal Activity")
            print("2. Mass Modification")
            print("3. Mass Rename")
            print("4. Fake Ransomware Attack")
            print("5. Create Test Files")
            print("6. Cleanup Test Files")
            print("7. Exit")

            choice = input("\nChoice: ")

            if choice == "1":
                self.normal_activity()

            elif choice == "2":
                self.mass_modification()

            elif choice == "3":
                self.mass_rename()

            elif choice == "4":
                self.fake_ransomware_attack()

            elif choice == "5":
                self.create_test_files()

            elif choice == "6":
                self.cleanup_test_files()

            elif choice == "7":
                print("\nGoodbye.")
                break

            else:
                print("\nInvalid choice.")

    # --------------------------------------------------
    # Utilities
    # --------------------------------------------------

    def create_test_files(self):

        print("\nCreating test files...")

        total = 0

        for directory_name, file_types in TEST_DIRECTORIES.items():

            directory = self.folder / directory_name
            directory.mkdir(parents=True, exist_ok=True)

            for base_name, extension, count in file_types:

                for i in range(1, count + 1):

                    file_path = (
                        directory /
                        f"{base_name}_{i}{extension}"
                    )

                    with open(file_path, "w") as file:

                        file.write(
                            f"Sample content for {file_path.name}\n"
                        )

                    total += 1

        print(f"Created {total} test files.")

    def cleanup_test_files(self):

        print("\nRemoving test files...")

        if not self.folder.exists():
            return

        for item in self.folder.iterdir():

            if item.is_file():
                item.unlink()

            elif item.is_dir():
                shutil.rmtree(item)

        print("Cleanup completed.")

    def get_test_files(self):
        return [
            path
            for path in self.folder.rglob("*")
            if path.is_file()
        ]
    

    def modify_file(self, file_path):

        with open(file_path, "a") as file:

            file.write("Normal user modification.\n")

    def rename_file(self, file_path, new_extension):

        new_file = file_path.with_suffix(new_extension)

        file_path.rename(new_file)

        return new_file
    
    def normal_activity(self):

        print("\nSimulating normal user activity...\n")

        files = self.get_test_files()

        if len(files) < 5:

            print("Please create test files first.")

            return

        selected = random.sample(files, 5)

        for file in selected:

            self.modify_file(file)

            print(f"Modified {file.name}")

            time.sleep(2)

        file = selected[0]

        renamed = self.rename_file(file, ".bak")

        print(f"Renamed {file.name} -> {renamed.name}")

        time.sleep(2)

        self.modify_file(renamed)

        print(f"Modified {renamed.name}")

        print("\nNormal activity completed.")

    
    def mass_modification(self):

        print("\nStarting mass modification attack...\n")

        files = self.get_test_files()

        if not files:
            print("Please create test files first.")
            return

        modified = 0

        for file in files:
            if not file.is_file():
                continue

            self.modify_file(file)

            modified += 1

            print(f"Modified {file.name}")

            time.sleep(OPERATION_DELAY)

        print(f"\nMass modification completed ({modified} files).")

    def mass_rename(self):

        print("\nStarting mass rename attack...\n")

        files = self.get_test_files()

        if not files:
            print("Please create test files first.")
            return

        renamed = 0

        for file in files:

            # Skip directories.only files
            if not file.is_file():
                continue

            new_file = self.rename_file(file, ".locked")

            renamed += 1

            print(f"{file.name} -> {new_file.name}")

            time.sleep(OPERATION_DELAY)

        print(f"\nMass rename completed ({renamed} files).")
    

    def encrypt_file(self, file_path):
        """
        Simulates ransomware encryption by overwriting the file
        with high-entropy random bytes.
        """

        try:
            MIN_ENCRYPTED_SIZE = 4096

            file_size = max(
                file_path.stat().st_size,
                MIN_ENCRYPTED_SIZE
)

            with open(file_path, "wb") as file:
                file.write(os.urandom(file_size))

        except Exception as e:
            print(f"Failed to encrypt {file_path.name}: {e}")


    def fake_ransomware_attack(self):

        print("\nStarting fake ransomware attack...\n")

        files = self.get_test_files()

        if not files:
            print("Please create test files first.")
            return

        processed = 0

        for file in files:

            if not file.is_file():
                continue

            
            self.encrypt_file(file)

            time.sleep(OPERATION_DELAY)

            
            encrypted_file = self.rename_file(file, ".locked")

            time.sleep(OPERATION_DELAY)

            
            self.encrypt_file(encrypted_file)

            processed += 1

            print(f"Encrypted {file.name} -> {encrypted_file.name}")

            time.sleep(OPERATION_DELAY)

        print(f"\nFake ransomware attack completed ({processed} files).")


if __name__ == "__main__":

    simulator = AttackSimulator()

    simulator.run()