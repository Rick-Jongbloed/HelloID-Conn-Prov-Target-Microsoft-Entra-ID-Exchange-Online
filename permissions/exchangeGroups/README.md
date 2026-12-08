# Exchange groups

Manages the membership of an account in distribution groups and mail-enabled security groups in Exchange Online. These groups cannot be managed via Microsoft Graph, see [groups](../groups/README.md) for Microsoft 365 groups and security groups.

> [!WARNING]
> **Beta endpoints of the Exchange Online Admin API**
> The scripts in this folder call the Exchange Online Admin API directly and mainly use its `beta` endpoint (`InvokeCommand`), which is only available for Exchange Online (cloud). This endpoint is not part of the [documented and generally available Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview); Microsoft can change or remove it at any time without notice.
>
> **We recommend the [HelloID Exchange Online connector](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-ExchangeOnline)** for managing Exchange Online permissions. It uses the supported [ExchangeOnlineManagement PowerShell module](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell).
>
> If you use these scripts, take into account that a change by Microsoft can make them stop working, and that they may then need to be adjusted.

> [!IMPORTANT]
> **Concurrent sessions** must be set to **1** for the connector to work correctly with the Exchange Online Admin API. If you use a higher value, you will get many unnecessary errors.

- **Permissions:** every distribution group and mail-enabled security group is a permission. The `Id` is the `ExchangeObjectId` of the group (the `Guid` can change during a tenant relocation). Grant and revoke also accept the `Guid` of existing entitlements.
- Grant and revoke are idempotent: already a member (grant) or not a member (revoke) counts as success.

| Script                 | Action                                                         |
| ---------------------- | -------------------------------------------------------------- |
| `permissions.ps1`      | Lists the groups as permissions                                |
| `grantPermission.ps1`  | Adds the account as member (`Add-DistributionGroupMember`)     |
| `revokePermission.ps1` | Removes the account as member (`Remove-DistributionGroupMember`) |
| `importPermission.ps1` | Imports the current memberships (entitlement import)           |
| `subPermissions.ps1`   | Grants and revokes groups dynamically, based on the contracts of the person |
| `subPermissionsImport.ps1` | Imports the memberships of the HelloID groups as sub permissions (entitlement import) |

## Dynamic permissions (sub permissions)

`subPermissions.ps1` determines the groups from the contracts of the person, like the dynamic permissions of the Exchange Online connector:

1. For every contract in conditions, the group is the group where `CustomAttribute1` = `Department.ExternalId` of the contract (server-side filter, groups synchronized from on-premises are skipped).
2. Not found or more than one: an audit log with an error, no grant for that contract.
3. Groups that are desired but not granted yet are granted; groups that were granted before (`CurrentPermissions`) but are no longer desired are revoked. Already a member (grant) or not a member (revoke) counts as success.

One dynamic permission in HelloID (for example *Exchange Online groups*) covers all groups of the person. The groups are created per department with the [resource script](../../resources/exchangeGroups/README.md), which sets `CustomAttribute1` and `CustomAttribute2`.

`subPermissionsImport.ps1` imports the members of the groups with `CustomAttribute2` = `HelloID Dynamic Distribution Group` as sub permissions of the permission with reference `exchangeGroups`. Use either the static import (`importPermission.ps1`) or this one for the same groups, not both.

> [!NOTE]
> Adjust `$correlationField` and the contract field (`Department.ExternalId`) in `subPermissions.ps1` when the groups are linked to something else, for example the title. The value must match what the resource script writes.

| Situation | Use |
| --------- | --- |
| A fixed set of groups, granted with business rules or requested in the self-service product | Static: `permissions.ps1`, `grantPermission.ps1`, `revokePermission.ps1`, `importPermission.ps1` |
| One group per department (or other contract field), automatically following the contracts | Resource script + `subPermissions.ps1` + `subPermissionsImport.ps1` |

## Required permissions

These scripts use the [Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview) (REST). The ExchangeOnlineManagement module is not used and no Microsoft Graph permissions are needed.

| Type                                                   | Permission                                                    |
| ------------------------------------------------------ | ------------------------------------------------------------- |
| API permission (Office 365 Exchange Online, application) | `Exchange.AdminAPI.ManageAsApp` (formerly `Exchange.ManageAsApp` / `Exchange.ManageAsAppV2`) |
| Entra ID role assigned to the app registration         | **Exchange Recipient Administrator**                          |
> **Note:** this permission is not in the Microsoft Graph list. In the App Registration go to **API permissions** > **Add a permission** > **APIs my organization uses**, search for **Office 365 Exchange Online**, choose **Application permissions** and grant admin consent.

## Remarks

The lookup in `subPermissions.ps1` and the import in `subPermissionsImport.ps1` use `-Filter` on `Get-DistributionGroup` via the beta `InvokeCommand` endpoint.
