# Resources: Exchange distribution groups

`resources.ps1` creates distribution groups in Exchange Online, based on the resource data (`ExternalId` and `DisplayName` of the source data, for example departments). The distribution groups are used by the dynamic permissions in [permissions/exchangeGroups](../../permissions/exchangeGroups/README.md). The script uses the [Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview) (REST), not the ExchangeOnlineManagement module.

> [!WARNING]
> **Beta endpoints of the Exchange Online Admin API**
> The script in this folder calls the Exchange Online Admin API directly and mainly uses its `beta` endpoint (`InvokeCommand`), which is only available for Exchange Online (cloud). This endpoint is not part of the [documented and generally available Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview); Microsoft can change or remove it at any time without notice.
>
> **We recommend the [HelloID Exchange Online connector](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-ExchangeOnline)** for creating Exchange Online groups and shared mailboxes. It has its own resource scripts and uses the supported [ExchangeOnlineManagement PowerShell module](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell).
>
> If you use this script, take into account that a change by Microsoft can make it stop working, and that it may then need to be adjusted.

> [!IMPORTANT]
> **Concurrent sessions** must be set to **1** for the connector to work correctly with the Exchange Online Admin API. If you use a higher value, you will get many unnecessary errors.

## How it works

1. All distribution groups are retrieved (`Get-DistributionGroup` with `-Filter "IsDirSynced -eq 'False'"`).
2. For every unique resource the distribution group with `CustomAttribute1` = `ExternalId` is looked up. Found: correlated, nothing changes (also not the name).
3. Not found: `New-DistributionGroup` creates the distribution group, then `Set-DistributionGroup` sets `CustomAttribute1` = `ExternalId` and `CustomAttribute2` = `HelloID Dynamic Distribution Group` (these cannot be set at creation). A new distribution group is not always found directly, so *not found* is retried within the time limit.

| Property | Value | Example (`DisplayName` = Human Resources - Zuid) |
| -------- | ----- | ------- |
| Name, DisplayName | `dg_` + `DisplayName` (max. 64 characters) | `dg_Human Resources - Zuid` |
| Alias, e-mail address | `dg_` + sanitized `DisplayName` @ `Organization` from the configuration | `dg_Human_Resources_Zuid@contoso.onmicrosoft.com` |
| `CustomAttribute1` | `ExternalId` of the resource (correlation) | `D02` |
| `CustomAttribute2` | `HelloID Dynamic Distribution Group` (used by the import) | |

- When setting the attributes failed in an earlier run, the next run finds the distribution group on its e-mail address and sets them (no second distribution group).
- An e-mail address used by an object with another `CustomAttribute1`, or more than one distribution group with the same `CustomAttribute1`: an error, nothing is created for that resource.
- At most `$maximumAmountToCreatePerRun` (50) per run; the remaining resources are created in the next run. Resource scripts are not bound to the 30-second limit of an action, so the script has no time limit of its own.
- DryRun (preview) creates nothing and logs what would be created.
- Distribution groups are never renamed or removed by this script.

Adjust `$namePrefix`, the name and the attributes in the script when the customer uses another convention. `$correlationField` and `$markerValue` must match the sub permission scripts.

## Configuration

`Organization` (for example `contoso.onmicrosoft.com` or a verified domain) is used as domain of the e-mail address and is required.

## Required permissions

| Type                                                   | Permission                                                    |
| ------------------------------------------------------ | ------------------------------------------------------------- |
| API permission (Office 365 Exchange Online, application) | `Exchange.AdminAPI.ManageAsApp` (formerly `Exchange.ManageAsApp` / `Exchange.ManageAsAppV2`) |
| Entra ID role assigned to the app registration         | **Exchange Recipient Administrator**                          |
> **Note:** this permission is not in the Microsoft Graph list. In the App Registration go to **API permissions** > **Add a permission** > **APIs my organization uses**, search for **Office 365 Exchange Online**, choose **Application permissions** and grant admin consent.
