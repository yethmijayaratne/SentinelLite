from src.baseline import create_baseline
from src.monitor import verify_integrity

print("\n================================")
print("       SENTINELLITE")
print("  File Integrity Monitoring")
print("================================")

print("\n1. Create Baseline")
print("2. Verify File Integrity")

choice = input("\nSelect an option (1/2): ")

folder_path = input("Enter folder path: ")

if choice == "1":

    create_baseline(folder_path)

elif choice == "2":

    verify_integrity(folder_path)

else:

    print("Invalid option. Please select 1 or 2.")