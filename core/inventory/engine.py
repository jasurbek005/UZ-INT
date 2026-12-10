from core.inventory.models import Asset
from core.authorization.engine import AuthorizationEngine
from core.authorization.models import Permission


class AssetInventory:

    def __init__(
        self,
        authorization: AuthorizationEngine,
        assets: tuple[Asset, ...] = (),
    ):
        self._authorization = authorization
        self._assets: dict[str, Asset] = {}

        for asset in assets:
            if not isinstance(asset, Asset):
                raise ValueError("Invalid asset")

            if asset.asset_id in self._assets:
                raise ValueError("Duplicate asset ID")

            self._assets[asset.asset_id] = asset

    def get_asset(
        self,
        principal_id: str,
        asset_id: str,
    ) -> Asset | None:

        decision = self._authorization.authorize(
            principal_id,
            asset_id,
            Permission.VIEW_ASSET,
        )

        if not decision.allowed:
            return None

        return self._assets.get(asset_id)

    def list_assets(
        self,
        principal_id: str,
    ) -> tuple[Asset, ...]:

        return tuple(
            asset
            for asset in self._assets.values()
            if self._authorization.authorize(
                principal_id,
                asset.asset_id,
                Permission.VIEW_ASSET,
            ).allowed
        )
