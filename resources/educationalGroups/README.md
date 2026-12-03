# Resources: educational teams

The resource scripts in this folder create educational teams in Microsoft Teams (template `educationClass`), based on the resource data: one team per unique `ExternalId` of the source data (for example classes or subjects), named `<prefix>_<ExternalId>_<school year>`. A team that already exists with the same display name is correlated. The created teams are used by the [educationalGroups](../../permissions/educationalGroups/README.md) permission scripts; that README explains the name convention, the school year and when to use which scripts.

| Script | How the team is created | Prefix (configuration) |
| ------ | ----------------------- | ---------------------- |
| `withoutActivationButton/resources.ps1` | One call: `POST /teams` with the `educationClass` template. The team is visible to the students directly. | `lessonTeamPrefix` (default `Les`) |
| `withActivationButton/resources.ps1` | First the Microsoft 365 group (`POST /groups`, with the education class settings), then the upgrade to a team with the `educationClass` template (up to 3 attempts). The teacher activates the team before the students see it. | `subjectTeamPrefix` (default `Vak`) |

- **Owner:** every team gets the Entra ID account in `ownerGuid` (configuration) as owner, because a team needs an owner.
- **Per run:** at most 200 teams are created (`$maximumAmountToCreatePerRun` at the top of the script). At the start of a school year several runs may be needed.

> [!IMPORTANT]
> `withActivationButton` only works in a Microsoft 365 **Education** tenant (A1/A3/A5 licenses): it sets the education property `Education_ObjectType` on the group. In another tenant the group is refused with *The following extension properties are not available: extension_..._Education_ObjectType*. `withoutActivationButton` also works in a tenant without education licenses.

> [!IMPORTANT]
> By default the resource scripts and `subPermissions.ps1` of the permissions use different prefixes (`lessonTeamPrefix` / `subjectTeamPrefix` versus `classTeamPrefix`). When the teams created here must be granted dynamically, use the same prefix in both scripts.

## Configuration

The settings are in `configuration.json` of [permissions/educationalGroups](../../permissions/educationalGroups/README.md#configuration), on top of the Entra ID connector configuration.

| Setting | Description | Mandatory |
| ------- | ----------- | --------- |
| `lessonTeamPrefix` | Prefix of the teams created by `withoutActivationButton` | No |
| `subjectTeamPrefix` | Prefix of the teams created by `withActivationButton` | No |
| `ownerGuid` | Object id of the Entra ID account that is set as owner of every created team | Yes |

## Required permissions

API permissions (Microsoft Graph, application):

| Permission                   | Used for                                       |
| ---------------------------- | ---------------------------------------------- |
| `Group.ReadWrite.All`        | Listing and creating the Microsoft 365 groups  |
| `Team.Create`                | Creating the educational teams                 |
| `TeamSettings.ReadWrite.All` | Team settings of the educational teams         |
| `TeamMember.ReadWrite.All`   | Team membership of the owner                   |

## Remarks

> [!NOTE]
> Creating Microsoft 365 groups and teams with the `educationClass` template takes time in Entra ID. Therefore `withActivationButton` creates the groups first and upgrades them to teams afterwards; doing both in one step makes the HelloID action time out before the groups are created.
