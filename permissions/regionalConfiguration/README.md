# Regional configuration

Sets the language, date and time format and time zone of the account's mailbox.

> [!WARNING]
> **Beta endpoints of the Exchange Online Admin API**
> The scripts in this folder call the Exchange Online Admin API directly and mainly use its `beta` endpoint (`InvokeCommand`), which is only available for Exchange Online (cloud). This endpoint is not part of the [documented and generally available Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview); Microsoft can change or remove it at any time without notice.
>
> **We recommend the [HelloID Exchange Online connector](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-ExchangeOnline)** for managing Exchange Online permissions. It uses the supported [ExchangeOnlineManagement PowerShell module](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell).
>
> If you use these scripts, take into account that a change by Microsoft can make them stop working, and that they may then need to be adjusted.

> [!IMPORTANT]
> **Concurrent sessions** must be set to **1** for the connector to work correctly with the Exchange Online Admin API. If you use a higher value, you will get many unnecessary errors.

- **Permissions:** one per configuration. The default is `MailboxRegionalConfiguration-NL`: language `nl-NL`, date format `dd-MM-yy`, time format `H:mm`, time zone `W. Europe Standard Time`, default folder names localized (e.g. `Inbox` becomes `Postvak IN`).
- To add a configuration, add a permission to `permissions.ps1` and an entry with the same id to `$regionalConfigurations` in `grantPermission.ps1`.
- There is **no revoke script**: the configuration stays as it is when the entitlement is revoked.

| Script                | Action                                                                 |
| --------------------- | ---------------------------------------------------------------------- |
| `permissions.ps1`     | Lists the regional configurations as permissions                      |
| `grantPermission.ps1` | Applies the configuration (`Set-MailboxRegionalConfiguration`)        |

## Required permissions

These scripts use the [Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview) (REST). The ExchangeOnlineManagement module is not used and no Microsoft Graph permissions are needed.

| Type                                                   | Permission                                                    |
| ------------------------------------------------------ | ------------------------------------------------------------- |
| API permission (Office 365 Exchange Online, application) | `Exchange.AdminAPI.ManageAsApp` (formerly `Exchange.ManageAsApp` / `Exchange.ManageAsAppV2`) |
| Entra ID role assigned to the app registration         | **Exchange Recipient Administrator**                          |
> **Note:** this permission is not in the Microsoft Graph list. In the App Registration go to **API permissions** > **Add a permission** > **APIs my organization uses**, search for **Office 365 Exchange Online**, choose **Application permissions** and grant admin consent.

## Remarks

### Invalid formats
Exchange Online can take more than 30 seconds to return an error for an invalid date or time format. The action then fails with a timeout instead of a clear error. Test a new configuration on one account first.
