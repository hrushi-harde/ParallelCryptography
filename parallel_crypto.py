import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from concurrent.futures import ThreadPoolExecutor

# ========= CONFIG =========
BLOCK_SIZE = 64 * 1024  # 64 KB per block; files are split into these blocks for parallel processing
KEY_SIZE = 32  # 256-bit AES key size
# ==========================

def generate_key():
    """
    Generate a random 256-bit AES key and save it to a file.
    This key will be used for both encryption and decryption.
    """
    key = get_random_bytes(KEY_SIZE)  # Generate secure random bytes
    with open("secret.key", "wb") as key_file:
        key_file.write(key)  # Save the key to a file
    print("[+] Key generated and saved to secret.key")

def load_key():
    """
    Load the previously generated secret key from the file.
    This ensures the same key is used for encryption and decryption.
    """
    with open("secret.key", "rb") as key_file:
        return key_file.read()

def encrypt_block(block_data, key):
    """
    Encrypt a single block of data using AES in EAX mode.
    EAX mode provides both encryption (confidentiality) and authentication (integrity).
    
    Returns:
        nonce + tag + ciphertext: All needed for decryption.
    """
    cipher = AES.new(key, AES.MODE_EAX)  # Create AES cipher in EAX mode
    ciphertext, tag = cipher.encrypt_and_digest(block_data)  # Encrypt and generate authentication tag
    return cipher.nonce + tag + ciphertext  # Prepend nonce and tag for decryption

def decrypt_block(block_data, key):
    """
    Decrypt a single block of data using AES in EAX mode.
    Verifies the authentication tag to ensure data integrity.
    
    Args:
        block_data: nonce + tag + ciphertext
    
    Returns:
        Decrypted plaintext data.
    """
    nonce = block_data[:16]  # First 16 bytes are nonce
    tag = block_data[16:32]  # Next 16 bytes are authentication tag
    ciphertext = block_data[32:]  # Remaining bytes are ciphertext
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)  # Initialize cipher with same nonce
    return cipher.decrypt_and_verify(ciphertext, tag)  # Decrypt and verify integrity

def parallel_encrypt(input_file, output_file, key):
    """
    Encrypt an entire file in parallel using multiple threads.
    Steps:
        1. Read file in BLOCK_SIZE chunks.
        2. Encrypt each block concurrently using ThreadPoolExecutor.
        3. Write all encrypted blocks to the output file.
    """
    # Read the input file in blocks
    with open(input_file, "rb") as f:
        blocks = []
        while True:
            chunk = f.read(BLOCK_SIZE)
            if not chunk:
                break
            blocks.append(chunk)

    # Encrypt blocks in parallel
    with ThreadPoolExecutor() as executor:
        encrypted_blocks = list(executor.map(lambda b: encrypt_block(b, key), blocks))

    # Write encrypted blocks to output file
    with open(output_file, "wb") as f:
        for block in encrypted_blocks:
            f.write(block)

    print(f"[+] Encryption completed: {output_file}")

def parallel_decrypt(input_file, output_file, key):
    """
    Decrypt an entire file in parallel using multiple threads.
    Steps:
        1. Read encrypted file in blocks (ciphertext + nonce + tag).
        2. Decrypt each block concurrently.
        3. Write decrypted blocks to output file.
    """
    encrypted_blocks = []
    with open(input_file, "rb") as f:
        while True:
            # Each encrypted block is BLOCK_SIZE + 16 bytes nonce + 16 bytes tag
            block = f.read(BLOCK_SIZE + 16 + 16)
            if not block:
                break
            encrypted_blocks.append(block)

    # Decrypt blocks in parallel
    with ThreadPoolExecutor() as executor:
        decrypted_blocks = list(executor.map(lambda b: decrypt_block(b, key), encrypted_blocks))

    # Write decrypted blocks to output file
    with open(output_file, "wb") as f:
        for block in decrypted_blocks:
            f.write(block)

    print(f"[+] Decryption completed: {output_file}")

if __name__ == "__main__":
    """
    Main execution flow:
        1. Generate key if it doesn't exist.
        2. Load the key.
        3. Encrypt the input file.
        4. Decrypt the encrypted file to verify correctness.
    """
    if not os.path.exists("secret.key"):
        generate_key()

    key = load_key()

    # Change 'bigfile.txt' to any file you want to encrypt/decrypt
    parallel_encrypt("bigfile.txt", "bigfile.enc", key)
    parallel_decrypt("bigfile.enc", "bigfile_decrypted.txt", key)
