from jose import jwe, JWTError

class JWEService:
    def encrypt(self, plaintext: str, aes_key: str) -> str:
        try:
            token_bytes = jwe.encrypt(plaintext=plaintext, key=aes_key, algorithm="dir", encryption="A256GCM")
            return token_bytes.decode("utf-8")
        except JWTError as e:
            raise ValueError(f"JWE encryption failed: {str(e)}")

    def decrypt(self, ciphertext: str, aes_key: str) -> str:
        try:
            decrypted_bytes = jwe.decrypt(ciphertext, aes_key)
            return decrypted_bytes.decode("utf-8")
        except JWTError as e:
            raise ValueError(f"JWE decryption failed: {str(e)}")
