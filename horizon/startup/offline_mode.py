import base64
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from opal_common.logger import logger

from horizon.startup.atomic_file import (
    remove_stale_temp_files,
    write_owner_only_file_atomically,
)
from horizon.startup.schemas import RemoteConfig, RemoteConfigBackup


class OfflineModeManager:
    """A backup for the remote config, in case the sidecar can't fetch the remote config."""

    def __init__(self, backup_path: Path, api_key: str):
        self._backup_path = backup_path
        self._api_key = api_key

    def _derive_backup_key(self, salt: bytes | None = None) -> tuple[bytes, bytes]:
        salt = secrets.token_bytes(16) if salt is None else base64.urlsafe_b64decode(salt)

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"Sidecar's local remote-config backup Key",
            backend=default_backend(),
        )
        # We don't bother extracting the actual cryptographic bytes from the API key
        # (which has a urlsafe encoding + a prefix),
        # The 512-bit entropy is still there, and HKDF's extract phase handles inputs of non-uniform
        # randomness.
        key_bytes = hkdf.derive(self._api_key.encode("utf-8"))
        return base64.urlsafe_b64encode(key_bytes), base64.urlsafe_b64encode(salt)

    def backup_config(self, remote_config: RemoteConfig):
        """Replace the backup with ``remote_config``, or leave it as it was when that fails.

        The file is written atomically, readable by its owner only. A failure is logged and does
        not stop the PDP, which has its config already.
        """
        logger.info(
            "Backing up remote config to {path}",
            path=self._backup_path,
        )

        enc_key, salt = self._derive_backup_key()
        try:
            self._backup_path.parent.mkdir(parents=True, exist_ok=True)
            content = RemoteConfigBackup(
                enc_remote_config=Fernet(enc_key).encrypt(remote_config.model_dump_json().encode()),
                key_derivation_salt=salt,
            ).model_dump_json()
            write_owner_only_file_atomically(self._backup_path, content)
        except Exception as e:  # noqa: BLE001 - best-effort: a failed backup must not fail startup
            logger.exception(f"Failed to backup sidecar config: {e}")

    def restore_config(self) -> RemoteConfig | None:
        """Read the config from the backup.

        Returns:
            The config, or None when there is no backup to start from: the file is missing,
            unreadable, damaged, written with another API key, or holds an empty config. What is
            wrong with it is logged.
        """
        logger.info(
            "Loading config from local backup at {path}",
            path=self._backup_path,
        )
        try:
            content = self._backup_path.read_bytes()
        except FileNotFoundError:
            logger.warning("Local backup file of sidecar config not found")
            return None
        except OSError as e:
            return self._reject_backup(f"cannot be read ({type(e).__name__})")

        try:
            backup = RemoteConfigBackup.model_validate_json(content)
            dec_key, _ = self._derive_backup_key(backup.key_derivation_salt)
            remote_config = RemoteConfig.model_validate_json(
                Fernet(dec_key).decrypt(backup.enc_remote_config)
            )
        except InvalidToken:
            return self._reject_backup("is damaged, or was written with another API key")
        except ValueError:
            # The file is not the JSON of a backup, or its salt is not base64.
            return self._reject_backup("is damaged")

        # A config from the control plane has both, so a backup without them is not one.
        if not (remote_config.opal_client and remote_config.context):
            return self._reject_backup("holds an empty config")
        return remote_config

    def _reject_backup(self, reason: str) -> None:
        logger.error(
            "The sidecar config backup at {path} {reason}. Starting as if there were none; the "
            "next config fetched from the control plane replaces it.",
            path=self._backup_path,
            reason=reason,
        )

    def process_remote_config(self, remote_config: RemoteConfig | None) -> RemoteConfig | None:
        """Back up the config that was fetched, or restore the last one when there is none."""
        remove_stale_temp_files(self._backup_path)
        if remote_config is None:
            # Cloud fetch failed, try to restore from backup
            remote_config = self.restore_config()
        else:
            # Cloud fetch succeeded, backup the fetched config
            self.backup_config(remote_config)

        # We handle enabling OPAL's offline mode in pdp.py
        return remote_config
