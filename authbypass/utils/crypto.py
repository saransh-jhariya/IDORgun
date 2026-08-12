"""Encrypted credential storage for AuthBypass CLI."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet


class CredentialStore:
    """Store and retrieve encrypted credentials."""

    def __init__(self, store_dir: Path):
        self.store_dir = store_dir
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.store_dir / ".keyfile"
        
        if not self.key_file.exists():
            key = Fernet.generate_key()
            with open(self.key_file, "wb") as f:
                f.write(key)
        else:
            with open(self.key_file, "rb") as f:
                key = f.read()
                
        self.fernet = Fernet(key)

    def encrypt_token(self, name: str, value: str) -> None:
        """Encrypt and save a token."""
        encrypted = self.fernet.encrypt(value.encode("utf-8"))
        token_file = self.store_dir / f"{name}.enc"
        with open(token_file, "wb") as f:
            f.write(encrypted)

    def decrypt_token(self, name: str) -> str:
        """Read and decrypt a token."""
        token_file = self.store_dir / f"{name}.enc"
        with open(token_file, "rb") as f:
            encrypted = f.read()
        return self.fernet.decrypt(encrypted).decode("utf-8")

    def list_credentials(self) -> list[str]:
        """Return names of stored credentials."""
        creds = []
        for file in self.store_dir.glob("*.enc"):
            creds.append(file.stem)
        return creds

    def delete_credential(self, name: str) -> bool:
        """Remove a stored credential."""
        token_file = self.store_dir / f"{name}.enc"
        if token_file.exists():
            token_file.unlink()
            return True
        return False
