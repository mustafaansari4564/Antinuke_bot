"""
Discord Anti-Nuke + Spam Protection
-----------------------------------
Features:
- Detects bursts of destructive audit-log actions by one actor.
- Detects and INSTANTLY acts on messages sent via a user-installed
  external app (the "raided without joining" pattern) - no threshold,
  no waiting window, because the invoker is identified, not just the app.
- Detects rapid message spam from members, bots, and webhooks, and
  bulk-deletes the whole burst (not just the message that crossed
  the threshold).
- Permanently quarantines offending guild members with a configured role.
- Deletes further messages from a spam source for the remainder of this
  bot session.
- Logs detections to a configured channel and DMs/alerts a role.
- Maintains in-memory role/channel snapshots and can recreate deleted
  roles/channels once a destructive burst stops.

Important:
- This is defensive moderation software. Test it in a private server first.
- A recreated Discord role/channel receives a NEW ID. Permission overwrites
  and external bot configurations that refer to the old ID cannot be
  restored exactly.
- Snapshots and spam-source blocks are in memory; they reset when the bot
  restarts.
- Configure QUARANTINE_ROLE_ID to an existing role. The bot does not
  create one. Its own role must sit ABOVE that role and above every
  role it might need to strip.
"""

import asyncio
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Optional

import discord
from dotenv import load_dotenv

load_dotenv()


# ---------------------------------------------------------------------------
# Configuration (.env)
# ---------------------------------------------------------------------------

ANTINUKE_BOT_TOKEN = os.environ["ANTINUKE_BOT_TOKEN"]
GUILD_ID = int(os.environ["GUILD_ID"])
LOG_CHANNEL_ID = int(os.environ["LOG_CHANNEL_ID"])
ALERT_ROLE_ID = int(os.environ.get("ALERT_ROLE_ID", "0"))
QUARANTINE_ROLE_ID = int(os.environ["QUARANTINE_ROLE_ID"])

EXEMPT_ROLE_IDS = {
    int(value.strip())
    for value in os.environ.get("EXEMPT_ROLE_IDS", "").split(",")
    if value.strip()
}

# Audit-log anti-nuke thresholds (role/channel bursts, mass bans, etc.)
ACTION_THRESHOLD = int(os.environ.get("ACTION_THRESHOLD", "5"))
ACTION_WINDOW_SECONDS = float(
    os.environ.get("ACTION_WINDOW_SECONDS", os.environ.get("WINDOW_SECONDS", "10"))
)

# Generic message-flood thresholds (plain accounts/bots typing fast)
SPAM_THRESHOLD = int(os.environ.get("SPAM_THRESHOLD", "5"))
SPAM_WINDOW_SECONDS = float(os.environ.get("SPAM_WINDOW_SECONDS", "10"))
SPAM_DELETE_FURTHER_MESSAGES = (
    os.environ.get("SPAM_DELETE_FURTHER_MESSAGES", "true").lower() == "true"
)
SPAM_PURGE_LIMIT = int(os.environ.get("SPAM_PURGE_LIMIT", "100"))

# External user-installed app messages: act on the FIRST one, no window.
EXTERNAL_APP_INSTANT_ACTION = (
    os.environ.get("EXTERNAL_APP_INSTANT_ACTION", "true").lower() == "true"
)

# Alerting
ALERT_DM_MEMBERS = os.environ.get("ALERT_DM_MEMBERS", "true").lower() == "true"

# Auto-restore settings
ENABLE_AUTO_RESTORE = os.environ.get("ENABLE_AUTO_RESTORE", "true").lower() == "true"
RESTORE_COOLDOWN_SECONDS = float(os.environ.get("RESTORE_COOLDOWN_SECONDS", "15"))

# Basic sanity checks
if ACTION_THRESHOLD < 1 or SPAM_THRESHOLD < 1:
    raise ValueError("Detection thresholds must be at least 1.")
if ACTION_WINDOW_SECONDS <= 0 or SPAM_WINDOW_SECONDS <= 0:
    raise ValueError("Detection windows must be greater than zero.")


# ---------------------------------------------------------------------------
# Discord intents and client
# ---------------------------------------------------------------------------

intents = discord.Intents.default()
intents.guilds = True
intents.members = True
intents.moderation = True
intents.messages = True
# Message Content Intent is NOT required; we never read message.content.

bot = discord.Client(intents=intents)


# ---------------------------------------------------------------------------
# Detection state
# ---------------------------------------------------------------------------

# actor_id -> timestamps of recent destructive audit-log actions
action_log: dict[int, deque] = defaultdict(deque)

# (guild_id, source_id) -> timestamps of recent plain-message spam
message_log: dict[tuple[int, int], deque] = defaultdict(deque)

# Sources already detected as spam during this process lifetime.
blocked_spam_sources: set[tuple[int, int]] = set()

# In-memory snapshot store
role_snapshot: dict[int, dict] = {}
channel_snapshot: dict[int, dict] = {}

# NOTE: whether a member is "already quarantined" is deliberately NOT cached
# in memory - quarantine_member() checks their LIVE roles instead. A cache
# here would keep treating someone as handled even after a moderator
# manually removes their quarantine role, which is exactly the bug this
# replaced.

last_attack_activity = 0.0
restore_task: Optional[asyncio.Task] = None
restore_lock = asyncio.Lock()

DESTRUCTIVE_ACTIONS = {
    discord.AuditLogAction.channel_delete,
    discord.AuditLogAction.channel_create,
    discord.AuditLogAction.role_delete,
    discord.AuditLogAction.role_create,
    discord.AuditLogAction.ban,
    discord.AuditLogAction.kick,
    discord.AuditLogAction.member_prune,
    discord.AuditLogAction.webhook_create,
    discord.AuditLogAction.webhook_delete,
    discord.AuditLogAction.guild_update,
}

RESTORE_TRIGGERS = {
    discord.AuditLogAction.channel_delete,
    discord.AuditLogAction.role_delete,
}


# ---------------------------------------------------------------------------
# General helpers
# ---------------------------------------------------------------------------

def is_exempt(member: discord.Member) -> bool:
    """Return True if the member has any configured exempt role."""
    return any(role.id in EXEMPT_ROLE_IDS for role in member.roles)


def classify_interaction(message: discord.Message):
    """
    Returns (invoker_user, is_external) for a message created by an
    interaction (slash command / component). is_external is True only
    when the app was authorized via USER_INSTALL and is NOT also
    installed to this guild - i.e. exactly the "raided without
    joining" pattern. Returns (None, False) for ordinary messages.
    """
    metadata = getattr(message, "interaction_metadata", None)
    if metadata is None:
        return None, False

    invoker = getattr(metadata, "user", None)

    is_user_install = False
    is_guild_install = False

    # Prefer the typed helper methods (discord.py 2.4+); fall back to the
    # raw owners dict if a different library version doesn't expose them.
    if hasattr(metadata, "is_user_integration"):
        try:
            is_user_install = bool(metadata.is_user_integration())
            is_guild_install = bool(metadata.is_guild_integration())
        except Exception:
            pass
    else:
        owners = getattr(metadata, "authorizing_integration_owners", {}) or {}
        # Keys may be an IntegrationType enum, an int, or a string
        # depending on library version - check every form.
        for key, value in owners.items():
            key_val = getattr(key, "value", key)
            if str(key_val) in ("1",):
                is_user_install = True
            if str(key_val) in ("0",):
                is_guild_install = True

    is_external = is_user_install and not is_guild_install
    return invoker, is_external


def snapshot_role(role: discord.Role) -> dict:
    return {
        "id": role.id,
        "name": role.name,
        "permissions": role.permissions.value,
        "color": role.color.value,
        "hoist": role.hoist,
        "mentionable": role.mentionable,
        "position": role.position,
    }


def snapshot_channel(channel: discord.abc.GuildChannel) -> dict:
    overwrites = {}

    for target, overwrite in channel.overwrites.items():
        allow, deny = overwrite.pair()
        overwrites[target.id] = {
            "type": "role" if isinstance(target, discord.Role) else "member",
            "allow": allow.value,
            "deny": deny.value,
        }

    return {
        "id": channel.id,
        "name": channel.name,
        "type": channel.type,
        "position": getattr(channel, "position", 0),
        "category_id": channel.category_id,
        "overwrites": overwrites,
        "topic": getattr(channel, "topic", None),
    }


async def refresh_snapshot(guild: discord.Guild) -> None:
    """Refresh the current baseline, excluding the quarantine role."""
    for role in guild.roles:
        if role.id != QUARANTINE_ROLE_ID and not role.managed:
            role_snapshot[role.id] = snapshot_role(role)

    for channel in guild.channels:
        channel_snapshot[channel.id] = snapshot_channel(channel)


class LogLevel:
    """Embed color + emoji per event severity."""
    INFO = (discord.Color.blurple(), "\u2139\uFE0F")
    SUCCESS = (discord.Color.green(), "\u2705")
    WARNING = (discord.Color.orange(), "\u26A0\uFE0F")
    ACTION = (discord.Color.red(), "\U0001F6A8")
    CRITICAL = (discord.Color.dark_red(), "\U0001F6AB")


def build_log_embed(
    title: str,
    description: str = "",
    level=LogLevel.INFO,
    fields: Optional[list[tuple[str, str, bool]]] = None,
) -> discord.Embed:
    color, emoji = level
    embed = discord.Embed(
        title=f"{emoji} {title}",
        description=description or None,
        color=color,
        timestamp=datetime.now(timezone.utc),
    )
    for name, value, inline in fields or []:
        embed.add_field(name=name, value=value, inline=inline)
    embed.set_footer(text="Anti-Nuke")
    return embed


async def log_event(
    guild: discord.Guild,
    title: str,
    description: str = "",
    level=LogLevel.INFO,
    fields: Optional[list[tuple[str, str, bool]]] = None,
    alert: bool = False,
) -> None:
    """Send an embed ("card") to the configured log channel and optionally alert a role."""
    embed = build_log_embed(title, description, level, fields)
    channel = guild.get_channel(LOG_CHANNEL_ID)

    if channel is not None:
        try:
            content = None
            if alert and ALERT_ROLE_ID:
                alert_role = guild.get_role(ALERT_ROLE_ID)
                if alert_role is not None:
                    content = alert_role.mention
            await channel.send(content=content, embed=embed)
        except discord.HTTPException as error:
            print(f"[LOG ERROR] Could not send to log channel: {error}")
    else:
        print(f"[LOG] {title}: {description}")

    if not alert or not ALERT_ROLE_ID or not ALERT_DM_MEMBERS:
        return

    alert_role = guild.get_role(ALERT_ROLE_ID)
    if alert_role is None:
        return

    dm_embed = build_log_embed(title, description, level, fields)
    dm_embed.set_author(name=guild.name, icon_url=guild.icon.url if guild.icon else None)
    for member in alert_role.members:
        try:
            await member.send(embed=dm_embed)
        except discord.HTTPException:
            pass


async def get_configured_quarantine_role(guild: discord.Guild) -> discord.Role:
    role = guild.get_role(QUARANTINE_ROLE_ID)

    if role is None:
        raise RuntimeError(
            "QUARANTINE_ROLE_ID was not found in this server. "
            "Check your .env file and the role ID."
        )

    return role


async def get_member_safely(guild: discord.Guild, user_id: int) -> Optional[discord.Member]:
    """Use cache first, then fetch from Discord if necessary."""
    member = guild.get_member(user_id)
    if member is not None:
        return member

    try:
        return await guild.fetch_member(user_id)
    except (discord.NotFound, discord.Forbidden, discord.HTTPException):
        return None


# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------

async def quarantine_member(guild: discord.Guild, member: discord.Member, reason: str) -> bool:
    """
    Permanently quarantine a member by replacing their roles with the
    configured quarantine role. No timed timeout is applied.
    """
    if member.id == guild.owner_id:
        await log_event(
            guild,
            "Quarantine blocked",
            f"Could not quarantine the server owner (`{member.id}`).",
            level=LogLevel.WARNING,
            alert=True,
        )
        return False

    if is_exempt(member):
        print(f"[EXEMPT] Skipping {member} ({member.id})")
        return False

    try:
        quarantine_role = await get_configured_quarantine_role(guild)

        # Check LIVE role state, not an in-memory flag: a moderator may have
        # manually removed quarantine since we last acted on this member, and
        # a stale "already handled" flag must never suppress re-quarantining.
        if quarantine_role in member.roles:
            return True

        bot_member = guild.me
        if bot_member is None:
            await log_event(
                guild,
                "Quarantine failed",
                "Could not resolve the bot's own member object.",
                level=LogLevel.WARNING,
                alert=True,
            )
            return False

        # Discord enforces role hierarchy for member.edit(roles=...) even
        # with Administrator: the bot's top role must be STRICTLY ABOVE
        # both (a) the quarantine role it's assigning and (b) every role
        # the target member currently holds. Checking only (a) misses the
        # common case where the target (e.g. another bot's auto-created
        # managed role) was inserted above the antinuke bot afterward.
        if quarantine_role >= bot_member.top_role:
            await log_event(
                guild,
                "Quarantine failed",
                "The Anti-Nuke bot's role must be above the quarantine role. "
                "Move it up in Server Settings -> Roles.",
                level=LogLevel.WARNING,
                alert=True,
            )
            return False

        if member.top_role >= bot_member.top_role:
            await log_event(
                guild,
                "Quarantine failed",
                f"{member.mention}'s highest role (**{member.top_role.name}**) is at "
                f"or above the Anti-Nuke bot's own role (**{bot_member.top_role.name}**). "
                "Administrator does not override role hierarchy - move the bot's role "
                "above EVERY role it may need to act on, including other bots' "
                "auto-created roles.",
                level=LogLevel.WARNING,
                fields=[("Member", f"{member.mention} (`{member.id}`)", False)],
                alert=True,
            )
            return False

        # BOT ACCOUNTS: every bot carries a Discord-managed integration role
        # (the shield/robot icon in Server Settings -> Roles). Managed roles
        # CANNOT be stripped via member.edit(roles=...), no matter the
        # hierarchy or permissions - Discord rejects the whole PATCH as
        # Forbidden. A bot also can't be meaningfully "quarantined" by role
        # swap anyway, since its managed role may itself carry permissions
        # we can't remove. The only real fix for a malicious bot is to
        # remove it from the server entirely.
        if member.bot:
            await member.ban(reason=f"Anti-Nuke: {reason} (bot account - banned, not role-quarantined)")
            await log_event(
                guild,
                "Bot account banned",
                "Bots carry a Discord-managed role that can't be stripped via role "
                "replacement, so banning is the only reliable response.",
                level=LogLevel.CRITICAL,
                fields=[
                    ("Bot", f"{member.mention} (`{member.id}`)", False),
                    ("Reason", reason, False),
                ],
                alert=True,
            )
            return True

        # HUMAN ACCOUNTS: preserve any managed role they hold (e.g. a Nitro
        # Booster role, or a Twitch/YouTube sub-integration role) instead of
        # trying to strip it - that would hit the same Forbidden error.
        keep_roles = [r for r in member.roles if r.managed]
        await member.edit(roles=keep_roles + [quarantine_role], reason=f"Anti-Nuke: {reason}")

        await log_event(
            guild,
            "Member quarantined",
            level=LogLevel.ACTION,
            fields=[
                ("Member", f"{member.mention} (`{member.id}`)", False),
                ("Reason", reason, False),
            ],
            alert=True,
        )
        return True

    except discord.Forbidden:
        await log_event(
            guild,
            "Quarantine failed",
            f"Missing permissions to quarantine {member} (`{member.id}`). "
            "Check Manage Roles, role hierarchy, and Ban Members (for bot accounts).",
            level=LogLevel.WARNING,
            alert=True,
        )
    except (discord.HTTPException, RuntimeError) as error:
        await log_event(
            guild,
            "Quarantine failed",
            f"Could not quarantine {member} (`{member.id}`): {error}",
            level=LogLevel.WARNING,
            alert=True,
        )

    return False


# ---------------------------------------------------------------------------
# External user-installed app detection (instant, first-try)
# ---------------------------------------------------------------------------

async def handle_external_app_message(message: discord.Message, invoker) -> None:
    """
    Acts immediately on a message sent via a user-installed app that is
    NOT installed to this guild - the "raided without joining" pattern.
    No threshold, no window: this fires on the very first such message.
    """
    guild = message.guild

    # Check the INVOKER's exemption (not message.author, which is the
    # external application's own account) before deleting anything.
    if invoker is not None:
        invoker_member = await get_member_safely(guild, invoker.id)
        if invoker_member is not None and is_exempt(invoker_member):
            return

    try:
        await message.delete()
    except (discord.Forbidden, discord.NotFound, discord.HTTPException):
        pass

    app_id = getattr(message, "application_id", None)

    if invoker is None:
        await log_event(
            guild,
            "External app message deleted",
            "Could not identify the invoking user from interaction metadata.",
            level=LogLevel.WARNING,
            fields=[("Application", f"`{app_id}`", False)],
            alert=True,
        )
        return

    member = await get_member_safely(guild, invoker.id)
    if member is None:
        await log_event(
            guild,
            "External app message deleted",
            f"Invoker `{invoker}` (`{invoker.id}`) is not a current guild member - "
            "message deleted, could not quarantine.",
            level=LogLevel.WARNING,
            alert=True,
        )
        return

    # Always log/alert on every detection - never suppressed by a stale
    # in-memory flag. quarantine_member() itself checks the member's live
    # role state and is a safe no-op if they're still quarantined.
    await log_event(
        guild,
        "External app detected",
        "A user-installed app (not installed to this server) was used.",
        level=LogLevel.ACTION,
        fields=[
            ("Invoker", f"{member.mention} (`{member.id}`)", False),
            ("Channel", message.channel.mention, True),
            ("Application", f"`{app_id}`", True),
        ],
        alert=True,
    )

    await quarantine_member(
        guild,
        member,
        "Used a user-installed external app (app not installed to this server)",
    )


# ---------------------------------------------------------------------------
# Generic message spam detection (plain accounts/bots/webhooks)
# ---------------------------------------------------------------------------

def get_message_source_id(message: discord.Message) -> int:
    """
    Group messages by application/webhook when Discord exposes those IDs.
    Otherwise group by the author account ID.
    """
    application_id = getattr(message, "application_id", None)
    if application_id:
        return int(application_id)
    if message.webhook_id:
        return int(message.webhook_id)
    return message.author.id


async def bulk_delete_burst(message: discord.Message, source_id: int, cutoff: datetime) -> int:
    """
    Deletes every message from this source in the channel since `cutoff`,
    not just the single message that crossed the threshold. Returns the
    number of messages removed (best effort - purge() already batches).
    """
    def check(m: discord.Message) -> bool:
        try:
            return get_message_source_id(m) == source_id
        except Exception:
            return False

    try:
        deleted = await message.channel.purge(
            limit=SPAM_PURGE_LIMIT,
            after=cutoff,
            check=check,
            bulk=True,
        )
        return len(deleted)
    except (discord.Forbidden, discord.HTTPException) as error:
        print(f"[PURGE ERROR] {error}")
        # Fall back to deleting just the triggering message.
        try:
            await message.delete()
        except (discord.Forbidden, discord.NotFound, discord.HTTPException):
            pass
        return 1


async def handle_message_spam(message: discord.Message) -> None:
    guild = message.guild
    if guild is None or guild.id != GUILD_ID:
        return

    if bot.user and message.author.id == bot.user.id:
        return

    # Exempt roles get ZERO restriction - not deleted, not rate-tracked, not
    # banned. This must be checked here, before ANY action, because the
    # delete/purge calls below used to run before quarantine_member()'s own
    # is_exempt() check, so an exempt bot's messages were still being wiped
    # even though it could never be banned/quarantined.
    if isinstance(message.author, discord.Member) and is_exempt(message.author):
        return

    # --- Path 1: external user-installed app -> instant action, no window ---
    invoker, is_external = classify_interaction(message)
    if is_external and EXTERNAL_APP_INSTANT_ACTION:
        await handle_external_app_message(message, invoker)
        return

    # --- Path 2: generic message-flood tracking ---
    source_id = get_message_source_id(message)
    key = (guild.id, source_id)

    if key in blocked_spam_sources:
        if SPAM_DELETE_FURTHER_MESSAGES:
            try:
                await message.delete()
            except (discord.Forbidden, discord.NotFound, discord.HTTPException):
                pass
        return

    now = time.monotonic()
    timestamps = message_log[key]
    timestamps.append(now)

    while timestamps and now - timestamps[0] > SPAM_WINDOW_SECONDS:
        timestamps.popleft()

    if len(timestamps) < SPAM_THRESHOLD:
        return

    blocked_spam_sources.add(key)

    # Delete the WHOLE burst, not just this message, using message.created_at
    # (wall-clock) rather than the monotonic timestamps used for windowing.
    cutoff = message.created_at - timedelta(seconds=SPAM_WINDOW_SECONDS)
    deleted_count = await bulk_delete_burst(message, source_id, cutoff)

    source_kind = (
        "application" if getattr(message, "application_id", None)
        else "webhook" if message.webhook_id
        else "user/bot account"
    )

    await log_event(
        guild,
        "Message spam detected",
        level=LogLevel.ACTION,
        fields=[
            ("Source", f"`{source_id}` ({source_kind})", False),
            ("Channel", message.channel.mention, True),
            ("Burst size", f"{len(timestamps)} in {SPAM_WINDOW_SECONDS:g}s", True),
            ("Deleted", str(deleted_count), True),
        ],
        alert=True,
    )

    if isinstance(message.author, discord.Member):
        await quarantine_member(
            guild,
            message.author,
            f"Message spam: {len(timestamps)} messages within {SPAM_WINDOW_SECONDS:g} seconds",
        )
    else:
        await log_event(
            guild,
            "Spam source not a guild member",
            f"Source `{source_id}`'s messages were deleted, but it cannot be role-quarantined.",
            level=LogLevel.INFO,
        )


@bot.event
async def on_message(message: discord.Message) -> None:
    await handle_message_spam(message)


# ---------------------------------------------------------------------------
# Auto-restore
# ---------------------------------------------------------------------------

async def restore_after_attack(guild: discord.Guild) -> None:
    async with restore_lock:
        await log_event(
            guild,
            "Auto-restore starting",
            "Destructive-action burst has stopped. Restoring from the in-memory snapshot.",
            level=LogLevel.INFO,
        )

        existing_role_ids = {role.id for role in guild.roles}
        missing_roles = [
            snapshot for role_id, snapshot in role_snapshot.items()
            if role_id not in existing_role_ids and role_id != QUARANTINE_ROLE_ID
        ]
        missing_roles.sort(key=lambda snapshot: snapshot["position"], reverse=True)

        for snapshot in missing_roles:
            try:
                new_role = await guild.create_role(
                    name=snapshot["name"],
                    permissions=discord.Permissions(snapshot["permissions"]),
                    color=discord.Color(snapshot["color"]),
                    hoist=snapshot["hoist"],
                    mentionable=snapshot["mentionable"],
                    reason="Anti-Nuke: restoring deleted role",
                )
                await log_event(
                    guild, "Role restored",
                    f"Recreated role **{new_role.name}** (new ID `{new_role.id}`).",
                    level=LogLevel.SUCCESS,
                )
            except (discord.Forbidden, discord.HTTPException) as error:
                await log_event(
                    guild, "Role restore failed",
                    f"Failed to recreate role `{snapshot['name']}`: {error}",
                    level=LogLevel.WARNING,
                )

        existing_channel_ids = {channel.id for channel in guild.channels}
        missing_channels = [
            snapshot for channel_id, snapshot in channel_snapshot.items()
            if channel_id not in existing_channel_ids
        ]
        missing_channels.sort(
            key=lambda snapshot: (
                0 if snapshot["type"] == discord.ChannelType.category else 1,
                snapshot["position"],
            )
        )

        for snapshot in missing_channels:
            try:
                channel_type = snapshot["type"]
                if channel_type == discord.ChannelType.category:
                    new_channel = await guild.create_category(
                        name=snapshot["name"], reason="Anti-Nuke: restoring deleted category",
                    )
                elif channel_type == discord.ChannelType.text:
                    new_channel = await guild.create_text_channel(
                        name=snapshot["name"], topic=snapshot["topic"],
                        reason="Anti-Nuke: restoring deleted text channel",
                    )
                elif channel_type == discord.ChannelType.voice:
                    new_channel = await guild.create_voice_channel(
                        name=snapshot["name"], reason="Anti-Nuke: restoring deleted voice channel",
                    )
                else:
                    continue
                await log_event(
                    guild, "Channel restored",
                    f"Recreated channel **{new_channel.name}** (new ID `{new_channel.id}`).",
                    level=LogLevel.SUCCESS,
                )
            except (discord.Forbidden, discord.HTTPException) as error:
                await log_event(
                    guild, "Channel restore failed",
                    f"Failed to recreate channel `{snapshot['name']}`: {error}",
                    level=LogLevel.WARNING,
                )

        await log_event(
            guild,
            "Restore pass finished",
            "Recreated objects have new IDs; review channel permissions and "
            "category placement manually.",
            level=LogLevel.SUCCESS,
        )
        await refresh_snapshot(guild)


async def schedule_restore_check(guild: discord.Guild) -> None:
    global restore_task
    try:
        while True:
            observed_activity = last_attack_activity
            await asyncio.sleep(RESTORE_COOLDOWN_SECONDS)
            if time.monotonic() - observed_activity >= RESTORE_COOLDOWN_SECONDS:
                if time.monotonic() - last_attack_activity >= RESTORE_COOLDOWN_SECONDS:
                    await restore_after_attack(guild)
                    break
    finally:
        restore_task = None


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@bot.event
async def on_ready() -> None:
    guild = bot.get_guild(GUILD_ID)

    if guild is None:
        print("[STARTUP ERROR] Bot is not in GUILD_ID. Check the configured server ID and invite.")
        return

    try:
        await get_configured_quarantine_role(guild)
    except RuntimeError as error:
        print(f"[STARTUP ERROR] {error}")
        return

    await refresh_snapshot(guild)

    print("=" * 60)
    print(f"Anti-Nuke online: {guild.name} ({guild.id})")
    print(f"Logged in as: {bot.user} ({bot.user.id})")
    print(f"Role snapshot: {len(role_snapshot)}")
    print(f"Channel snapshot: {len(channel_snapshot)}")
    print(f"Anti-nuke threshold: {ACTION_THRESHOLD} actions in {ACTION_WINDOW_SECONDS:g}s")
    print(f"Spam threshold: {SPAM_THRESHOLD} messages in {SPAM_WINDOW_SECONDS:g}s")
    print(f"External-app instant action: {EXTERNAL_APP_INSTANT_ACTION}")
    print(f"Auto-restore enabled: {ENABLE_AUTO_RESTORE}")
    print("=" * 60)


@bot.event
async def on_audit_log_entry_create(entry: discord.AuditLogEntry) -> None:
    global last_attack_activity, restore_task

    guild = entry.guild
    if guild is None or guild.id != GUILD_ID:
        return
    if entry.action not in DESTRUCTIVE_ACTIONS:
        return

    actor = entry.user
    if actor is None or (bot.user and actor.id == bot.user.id):
        return

    member = await get_member_safely(guild, actor.id)
    if member is not None and is_exempt(member):
        return

    now = time.monotonic()
    timestamps = action_log[actor.id]
    timestamps.append(now)
    while timestamps and now - timestamps[0] > ACTION_WINDOW_SECONDS:
        timestamps.popleft()

    print(f"[AUDIT MONITOR] actor={actor.id} action={entry.action.name} count={len(timestamps)}/{ACTION_THRESHOLD}")

    if ENABLE_AUTO_RESTORE and entry.action in RESTORE_TRIGGERS:
        last_attack_activity = now
        if restore_task is None or restore_task.done():
            restore_task = asyncio.create_task(schedule_restore_check(guild))

    if len(timestamps) >= ACTION_THRESHOLD:
        reason = (
            f"{len(timestamps)} destructive audit-log actions within "
            f"{ACTION_WINDOW_SECONDS:g} seconds (latest: {entry.action.name})"
        )
        if member is not None:
            await quarantine_member(guild, member, reason)
        else:
            await log_event(
                guild,
                "Nuke pattern detected (actor not a member)",
                f"Actor `{actor.id}` triggered anti-nuke detection but is not a "
                "current guild member - could not quarantine or ban.",
                level=LogLevel.CRITICAL,
                fields=[("Reason", reason, False)],
                alert=True,
            )
        timestamps.clear()


@bot.event
async def on_guild_role_update(before: discord.Role, after: discord.Role) -> None:
    if after.guild.id == GUILD_ID and after.id != QUARANTINE_ROLE_ID and not after.managed:
        role_snapshot[after.id] = snapshot_role(after)


@bot.event
async def on_guild_channel_update(before: discord.abc.GuildChannel, after: discord.abc.GuildChannel) -> None:
    if after.guild.id == GUILD_ID:
        channel_snapshot[after.id] = snapshot_channel(after)


@bot.event
async def on_guild_channel_create(channel: discord.abc.GuildChannel) -> None:
    if channel.guild.id == GUILD_ID:
        channel_snapshot[channel.id] = snapshot_channel(channel)


@bot.event
async def on_guild_role_create(role: discord.Role) -> None:
    if role.guild.id == GUILD_ID and role.id != QUARANTINE_ROLE_ID and not role.managed:
        role_snapshot[role.id] = snapshot_role(role)


@bot.event
async def on_guild_channel_delete(channel: discord.abc.GuildChannel) -> None:
    # Keep the last known snapshot so restore can recreate it.
    pass


@bot.event
async def on_guild_role_delete(role: discord.Role) -> None:
    # Keep the last known snapshot so restore can recreate it.
    pass


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    bot.run(ANTINUKE_BOT_TOKEN)