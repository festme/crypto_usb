import cryptography
from cryptography.fernet import Fernet
import os

def generate_key():
    gen_key = Fernet.generate_key()
    with open("secret.key", "wb") as key_file:
        key_file.write(gen_key)
        report = "Key generated and saved to secret.key\n" \
        f"Key: {gen_key.decode()}\n"
    return report

def encrypt(key, data):
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(data.encode())
    return encrypted_data
    

def decrypt(key, encrypted_data):
    fernet = Fernet(key)
    decrypted_data = fernet.decrypt(encrypted_data).decode()
    return decrypted_data

def main():
    # Generate and save key
    while True:
        try:
            print("enter message to encrypt:")
            message = input().strip()
            if not message:
                raise ValueError("Message cannot be empty.")
            else:
                key = generate_key().split("Key: ")[1].strip()
                encrypted = encrypt(key.encode(), message)
                print(f"Encrypted message: {encrypted.decode()}")
                is_decrypted = True
            while is_decrypted:
                print("enter message to decrypt (paste the encrypted message):")
                message_encrypted = input().strip()
                if not message_encrypted:
                    raise ValueError("Encrypted message cannot be empty.")
                print("enter key to decrypt:")  
                key_input = input().strip()
                if key_input != key:
                    raise ValueError("Incorrect key provided for decryption.")
                decrypted = decrypt(key.encode(), message_encrypted.encode())
                print(f"Decrypted message: {decrypted}")
                is_decrypted = False
                break
        except ValueError as ve:
            print(ve)


if __name__ == "__main__":
    main()