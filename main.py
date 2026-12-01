from src.baseline import create_baseline

print("===== SentinelLite =====")
print("File Integrity Monitoring Tool")
print("========================")

folder_path = input("\nEnter the folder you want to monitor: ")

create_baseline(folder_path)