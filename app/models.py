from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ReturnCode(BaseModel):
    code: int
    type: Literal["success", "softReboot", "hardReboot", "retry", "failed"] = "success"


DEFAULT_RETURN_CODES = [
    ReturnCode(code=0, type="success"),
    ReturnCode(code=1707, type="success"),
    ReturnCode(code=3010, type="softReboot"),
    ReturnCode(code=1641, type="hardReboot"),
    ReturnCode(code=1618, type="retry"),
]


class DetectionRule(BaseModel):
    type: Literal["msi", "file", "registry", "script"] = "script"
    # MSI
    product_code: str = ""
    product_version: str = ""
    version_operator: Literal["notConfigured", "equal", "notEqual", "greaterThanOrEqual",
                              "greaterThan", "lessThanOrEqual", "lessThan"] = "notConfigured"
    # Fichero / carpeta
    path: str = ""
    file_or_folder: str = ""
    file_detection: Literal["exists", "version", "modifiedDate"] = "exists"
    file_version: str = ""
    # Registro
    key_path: str = ""
    value_name: str = ""
    registry_detection: Literal["exists", "doesNotExist", "string", "version", "integer"] = "exists"
    registry_value: str = ""
    check_32bit: bool = False
    # Script
    display_name_match: str = ""
    script: str = ""


class AppConfig(BaseModel):
    setup_file: str
    display_name: str
    publisher: str = ""
    version: str = ""
    description: str = ""
    category: str = ""
    owner: str = ""
    developer: str = ""
    notes: str = ""
    information_url: str = ""
    privacy_url: str = ""
    use_wrapper: bool = True
    install_args: str = ""
    uninstall_args: str = ""
    install_command: str = ""
    uninstall_command: str = ""
    install_context: Literal["system", "user"] = "system"
    restart_behavior: Literal["suppress", "allow", "basedOnReturnCode", "force"] = "suppress"
    max_runtime: int = Field(60, ge=1, le=1440)
    # Límite propio del wrapper: si el instalador no termina, se registra el diagnóstico y se cierra
    install_timeout: int = Field(30, ge=1, le=1440)
    architecture: Literal["x64", "x86", "arm64", "x64x86", "all"] = "x64x86"
    min_os: str = "W10_21H2"
    min_disk_mb: int | None = None
    min_memory_mb: int | None = None
    detection: DetectionRule = Field(default_factory=DetectionRule)
    return_codes: list[ReturnCode] = Field(default_factory=lambda: list(DEFAULT_RETURN_CODES))
    allow_available_uninstall: bool = True
    tenant_id: str = ""
