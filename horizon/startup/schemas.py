from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RemoteConfig(BaseModel):
    # An error names the field and what is wrong with it, never the value.
    model_config = ConfigDict(hide_input_in_errors=True)

    opal_common: dict[str, Any] = Field(default_factory=dict)
    opal_client: dict[str, Any] = Field(default_factory=dict)
    pdp: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)


class RemoteConfigBackup(BaseModel):
    """A backup for the remote config, in case the sidecar can't fetch the remote config."""

    enc_remote_config: bytes
    key_derivation_salt: bytes
