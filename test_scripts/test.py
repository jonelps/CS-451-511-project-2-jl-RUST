def read_hashes(file_path):
    with open(file_path, "rb") as f:
        bytes_data = f.read()

    # Define the hash size based on your hashing algorithm, e.g., 16 for MD5, 32 for SHA-256
    hash_size = 16  # Change this to match the hash algorithm used (e.g., 32 for SHA-256)

    print("Hexadecimal representations of hashes:")
    for i in range(0, len(bytes_data), hash_size):
        # Convert each hash slice to hexadecimal
        hex_representation = bytes_data[i:i+hash_size].hex()
        print(hex_representation)

read_hashes("output.txt")

