import os

directory = input("Enter a directory path (leave empty for current directory): ")
if directory == "": directory = "."

all_files = []
for root, dirs, files in os.walk(directory):
    for file in files:
        all_files.append(os.path.join(root, file))

print(f"File list: {all_files}")
