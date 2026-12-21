/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright 2026 125hz
 * Madeira Converter Exception: see LICENSE-EXCEPTION.md */
#ifndef MADEIRA_DOCK_CLIENT_LAYOUT_H
#define MADEIRA_DOCK_CLIENT_LAYOUT_H
#include <stdint.h>
#include <stdbool.h>
struct dock_client_layout {
    const char *sha256;
    int revision;
    uintptr_t engine_user, engine_result, engine_manager;
    uintptr_t logon, logged_on, connected, cached, select_account, token;
    uintptr_t running, subscribed, subscriptions, launch, install_dir;
    /* ml1990: IClientUserMap slot 71, RequestCustomBinaries (see CLIENT_LAYOUTS.md). */
    uintptr_t ceg_request;
    /* Offline logon: IClientUserMap slots 5 GetLogonState, 214 CanLogonOffline,
     * 215 LogOnOffline (215 and 216 in 202611: slot_can_offline and
     * slot_logon_offline below; see CLIENT_LAYOUTS.md). Valve's client decides whether the
     * account may log on offline, from the offline logon ticket it fetched itself
     * during an earlier online logon. */
    uintptr_t logon_state, can_offline, logon_offline;
    /* Friends (see CLIENT_LAYOUTS.md): CSteamClient slot 13 GetIClientFriends, then
     * IClientFriendsMap slots 7 GetFriendCount, 10 GetFriendByIndex, 13
     * GetFriendPersonaState, 14 GetFriendPersonaName, 23 GetFriendGamePlayed,
     * 93 GetFriendRichPresence, 215 InviteUserToGame, 194 NotifyLobbyJoinRequested,
     * 195 NotifyRichPresenceJoinRequested, 4 GetPersonaState, 5 SetPersonaState, 32 RequestUserInformation. Friends sign-in: CSteamClient
     * slot 69 GetIClientSharedConnection, then IClientSharedConnectionMap slots 0
     * AllocateSharedConnection and 2 SendMessage. Zero where a build was not inspected
     * (202609): the friends feature is then unavailable and the launch is unaffected. */
    uintptr_t engine_friends, friend_count, friend_by_index, friend_state, friend_name,
        friend_game, friend_presence, friend_invite, friend_join_lobby, friend_join_presence,
        persona_state, set_persona_state, request_user_info,
        engine_shared, shared_allocate, shared_send;
    /* IClientUserMap slots that are not the same in every pinned build: BIsSubscribedApp,
     * GetSubscribedApps, CanLogonOffline and LogOnOffline are 181, 182, 214 and 215 in
     * 202601 and 202609, and 182, 183, 215 and 216 in 202611, whose table has a method
     * inserted at slot 80 (see CLIENT_LAYOUTS.md). Every other slot Dock calls has the same
     * number in all pinned builds and stays a constant at its call. A call through one of
     * these is made only after dock_method_is() matched the same slot against its RVA. */
    unsigned slot_subscribed, slot_subscriptions, slot_can_offline, slot_logon_offline;
};
const struct dock_client_layout *dock_client_layout(const char *sha256);
bool dock_method_is(uintptr_t module, void *object, unsigned slot, uintptr_t rva);
#endif
