import os

directory = input("Enter a directory path (leave empty for current directory): ")
if directory == "": directory = "."

files = [
    f for f in os.listdir(directory)
    if os.path.isfile(os.path.join(directory, f))
]

print(f"File list: {files}")
