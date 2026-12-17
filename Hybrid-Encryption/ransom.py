import os

from Crypto.Cipher import AES
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64

def cleanup_encrypted_files(base_path='to_encrypt'):
    """
    Walk through all directories in base_path and delete files ending with .enc
    """
    if not os.path.exists(base_path):
        print(f"Path {base_path} does not exist")
        return
    
    deleted_count = 0
    
    for root, dirs, files in os.walk(base_path):
        for file in files:
            if file.endswith('.enc'):
                file_path = os.path.join(root, file)
                try:
                    os.remove(file_path)
                    print(f"Deleted: {file_path}")
                    deleted_count += 1
                except Exception as e:
                    print(f"Error deleting {file_path}: {e}")
    
    print(f"\nTotal files deleted: {deleted_count}")

if __name__ == "__main__":
    cleanup_encrypted_files()
    # Remove symmetric_keys.txt if it exists
    symmetric_keys_file = 'symmetric_keys.txt'
    if os.path.exists(symmetric_keys_file):
        try:
            os.remove(symmetric_keys_file)
            print(f"Deleted: {symmetric_keys_file}")
        except Exception as e:
            print(f"Error deleting {symmetric_keys_file}: {e}")
    symmetric_keys_file = 'symmetric_keys.txt.enc'
    if os.path.exists(symmetric_keys_file):
        try:
            os.remove(symmetric_keys_file)
            print(f"Deleted: {symmetric_keys_file}")
        except Exception as e:
            print(f"Error deleting {symmetric_keys_file}: {e}")

# A symmetric encryption key (32 bytes for AES-256)
# An assymetric encryption key pair (save them to files)
# walk all the files in to_encrypt directory
# encrypt each file with a different symmetric key
# write all symmetric keys to a file, encrypted with the assymetric public key
# for security we will not delete the original files

def generate_symmetric_key():
    return os.urandom(32)  # AES-256 keysize

from Crypto.PublicKey import RSA
def generate_asymmetric_keypair():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    with open("private.pem", "wb") as priv_file:
        priv_file.write(private_key)
    with open("public.pem", "wb") as pub_file:
        pub_file.write(public_key)

def encrypt_dir(directory, public_key_path="public.pem"):
    symmetric_keys_file = "symmetric_keys.txt"

    # Load the public key
    with open(public_key_path, "rb") as pub_file:
        public_key = RSA.import_key(pub_file.read())
    cipher_rsa = PKCS1_OAEP.new(public_key)

    for root, _, files in os.walk(directory):
        for file in files:
            file_path = os.path.join(root, file)
            symmetric_key = generate_symmetric_key()
            cipher_aes = AES.new(symmetric_key, AES.MODE_EAX)
            
            with open(file_path, "rb") as f:
                plaintext = f.read()
            
            ciphertext, tag = cipher_aes.encrypt_and_digest(plaintext)
            
            enc_file_path = (file_path + '.enc').replace('to_encrypt/', 'to_decrypt/')
            os.makedirs(os.path.dirname(enc_file_path), exist_ok=True)
            with open(enc_file_path, "wb") as f:
                [f.write(x) for x in (cipher_aes.nonce, tag, ciphertext)]
            
            with open("symmetric_keys.txt", "a") as key_file:
                key_file.write(f"{file_path}:{symmetric_key.hex()}\n")
            
            with open("symmetric_keys.txt.enc", "a") as enckey_file:
                encrypted_symmetric_key = cipher_rsa.encrypt(f"{file_path}:{symmetric_key.hex()}".encode('utf-8'))
                enckey_file.write(base64.b64encode(encrypted_symmetric_key).decode('utf-8')+"\n")
    
generate_asymmetric_keypair()
encrypt_dir("./to_encrypt")