import hashlib
from cryptography.fernet import Fernet

def generate_key():
    """Generate a new encryption key"""
    return Fernet.generate_key()

def encrypt_file(file_data, key):
    """
    Encrypt file data and return encrypted data with hash
    Returns: (encrypted_data, hash_value)
    """
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(file_data)

    # Generate hash of original file for integrity verification
    hash_value = hashlib.sha256(file_data).hexdigest()

    return encrypted_data, hash_value

def decrypt_file(encrypted_data, key, expected_hash):
    """
    Decrypt file data after verifying hash
    Returns: (success, decrypted_data_or_error_message)
    """
    try:
        fernet = Fernet(key)
        decrypted_data = fernet.decrypt(encrypted_data)

        # Verify hash
        calculated_hash = hashlib.sha256(decrypted_data).hexdigest()

        if calculated_hash != expected_hash:
            return False, "Hash verification failed! File may have been tampered with."

        return True, decrypted_data
    except Exception as e:
        return False, f"Decryption failed: {str(e)}"
