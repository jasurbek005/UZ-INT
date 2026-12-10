from dataclasses import dataclass
from enum import Enum


class AssetType(str, Enum):
    SERVER = "server"
    WORKSTATION = "workstation"
    NETWORK_DEVICE = "network_device"
    APPLICATION = "application"
    DATABASE = "database"


class Criticality(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Asset:
    asset_id: str
    name: str
    asset_type: AssetType
    owner: str
    criticality: Criticality
    environment: str = "laboratory"

    def __post_init__(self):
        for value in (
            self.asset_id,
            self.name,
            self.owner,
        ):
            if not isinstance(value, str):
                raise ValueError("Invalid asset field")

            if not value.strip() or len(value) > 128:
                raise ValueError("Invalid asset field")

        if not isinstance(self.asset_type, AssetType):
            raise ValueError("Invalid asset type")

        if not isinstance(self.criticality, Criticality):
            raise ValueError("Invalid criticality")

        if self.environment != "laboratory":
            raise ValueError("Unsupported environment")
