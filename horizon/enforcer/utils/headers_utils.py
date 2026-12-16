from collections.abc import Mapping
from typing import Any


def get_case_insensitive(dictionary: Mapping[Any, str], key: object) -> str | None:
    if isinstance(key, str):
        return next((dictionary[k] for k in dictionary if k.lower() == key.lower()), None)
    return dictionary.get(key, None)
