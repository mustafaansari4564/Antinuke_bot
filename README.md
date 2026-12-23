# Antinuke Bot

Anti-nuke and spam protection for a Discord server, built with [discord.py](https://discordpy.readthedocs.io/).

## Features

- **Nuke burst detection.** Watches the audit log and quarantines anyone who performs 5 destructive actions within 10 seconds (channel or role create/delete, ban, kick, member prune, webhook create/delete, server update).
- **External app raids.** Acts on the first message sent through a user-installed app that is not installed on the server. The message is deleted and the person who ran the app is quarantined.
- **Spam floods.** 5 messages in 10 seconds from one user, bot, app or webhook removes the burst. Further messages from that source are deleted until the bot restarts.
- **Quarantine.** Replaces a member's roles with a quarantine role (Discord-managed roles are kept). Offending bot accounts are banned, because their managed role cannot be removed.
- **Auto-restore.** Once deletions stop for 15 seconds, recreates deleted roles, categories, text channels and voice channels.
- **Alerts.** Posts embeds to a log channel, mentions a staff role and DMs its members.
- **Exempt roles.** Members with these roles are never restricted.

## Requirements

- Python 3.10+
- discord.py 2.4+
- python-dotenv

## Setup

### 1. Discord Developer Portal

Enable the **Server Members Intent**. The Message Content Intent is not needed.

### 2. Invite the bot

Give it these permissions: View Channels, View Audit Log, Manage Roles, Manage Channels, Manage Messages, Read Message History, Send Messages, Embed Links, Ban Members.

To recreate a role, the bot must itself have every permission that role had.

### 3. Set up roles

Create a quarantine role. Then move the bot's role **above** the quarantine role and above every role it may need to act on.

### 4. Install

```bash
git clone https://github.com/mustafaansari4564/Antinuke_bot.git
cd Antinuke_bot
pip install -r requirements.txt
```

### 5. Configure

Create a `.env` file:

```env
ANTINUKE_BOT_TOKEN=your_bot_token
GUILD_ID=your_server_id
LOG_CHANNEL_ID=log_channel_id
QUARANTINE_ROLE_ID=quarantine_role_id

# Optional
ALERT_ROLE_ID=staff_role_id
EXEMPT_ROLE_IDS=role_id_1,role_id_2
```

Never commit your `.env` file.

### 6. Run

```bash
python antinuke_bot.py
```

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ANTINUKE_BOT_TOKEN` | required | Bot token |
| `GUILD_ID` | required | The server to protect |
| `LOG_CHANNEL_ID` | required | Where detections are logged |
| `QUARANTINE_ROLE_ID` | required | Existing role given to offenders |
| `ALERT_ROLE_ID` | off | Role to mention and DM |
| `EXEMPT_ROLE_IDS` | none | Comma-separated role IDs to ignore |
| `ACTION_THRESHOLD` | `5` | Destructive actions that trigger quarantine |
| `ACTION_WINDOW_SECONDS` | `10` | Time window for those actions |
| `SPAM_THRESHOLD` | `5` | Messages that count as a flood |
| `SPAM_WINDOW_SECONDS` | `10` | Time window for those messages |
| `SPAM_DELETE_FURTHER_MESSAGES` | `true` | Keep deleting from a flagged source |
| `SPAM_PURGE_LIMIT` | `100` | Maximum messages scanned when purging |
| `EXTERNAL_APP_INSTANT_ACTION` | `true` | Act on the first external app message |
| `ALERT_DM_MEMBERS` | `true` | DM members of the alert role |
| `ENABLE_AUTO_RESTORE` | `true` | Recreate deleted roles and channels |
| `RESTORE_COOLDOWN_SECONDS` | `15` | Quiet time before restoring |

## Known limitations

Test in a private server first.

- **Restored channels lose their permissions, category and position.** A private channel can come back visible to everyone. Check permissions after any restore, or set `ENABLE_AUTO_RESTORE=false`.
- **One deletion is enough to start a restore.** Any role or channel deletion by a non-exempt member is undone, even an intentional one.
- **Restores can create duplicates.** Deleted items stay in the snapshot, so a later restore may create them again.
- **Trusted bots can be banned.** Give your other bots an exempt role, or a few quick replies will count as spam.
- Restored items get new IDs, and members are not re-given restored roles.
- Forum, stage and other channel types are not restored.
- The server owner cannot be quarantined.
- One server per running bot.
- Snapshots and blocked sources are held in memory and reset on restart. A flagged member's messages are deleted until then, even if a moderator lifts the quarantine.
