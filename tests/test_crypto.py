"""Test encrypted credential storage."""

from __future__ import annotations

from authbypass.utils.crypto import CredentialStore


def test_crypto_roundtrip(tmp_path):
    store = CredentialStore(tmp_path)
    
    store.encrypt_token("mytoken", "secret123")
    assert store.decrypt_token("mytoken") == "secret123"


def test_list_credentials(tmp_path):
    store = CredentialStore(tmp_path)
    
    store.encrypt_token("tok1", "val1")
    store.encrypt_token("tok2", "val2")
    
    creds = store.list_credentials()
    assert set(creds) == {"tok1", "tok2"}


def test_delete_credential(tmp_path):
    store = CredentialStore(tmp_path)
    
    store.encrypt_token("tok1", "val1")
    assert store.delete_credential("tok1") is True
    assert store.list_credentials() == []
    
    assert store.delete_credential("nonexistent") is False


def test_crypto_keyfile_reused(tmp_path):
    store1 = CredentialStore(tmp_path)
    store1.encrypt_token("tok", "val")
    
    store2 = CredentialStore(tmp_path)
    assert store2.decrypt_token("tok") == "val"
