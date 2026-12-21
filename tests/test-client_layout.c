/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright 2026 125hz
 * Madeira Converter Exception: see LICENSE-EXCEPTION.md */
#include "client_layout.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
    const struct dock_client_layout *jan = dock_client_layout(
        "71b391fe9f3e2006cbc81a5c75eef3eb4186012deabfdb2c8b7e8d4850ecf640");
    const struct dock_client_layout *sep = dock_client_layout(
        "caba4826aa3501039d095aee1843a6bfb270fb43a3ab4455b2d6733223579fee");
    const struct dock_client_layout *nov = dock_client_layout(
        "669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b");
    assert(jan && sep && jan != sep && jan->revision == 202601 && sep->revision == 202609);
    assert(nov && nov != jan && nov != sep && nov->revision == 202611);
    assert(!dock_client_layout(NULL) && !dock_client_layout("") && !dock_client_layout("71b391fe"));
    char changed[66]; strcpy(changed, jan->sha256); changed[63] = '1';
    assert(!dock_client_layout(changed));
    strcpy(changed, jan->sha256); strcat(changed, "0");
    assert(!dock_client_layout(changed));
    uintptr_t base = 0x10000000;
    void *vtable[216] = {0}; void **object = vtable;
    vtable[8] = (void *)(base + jan->engine_user);
    assert(dock_method_is(base, &object, 8, jan->engine_user));
    assert(!dock_method_is(base, &object, 8, sep->engine_user));
    assert(!dock_method_is(base, &object, 7, jan->engine_user));
    assert(jan->ceg_request == 0x82a8c0 && sep->ceg_request == 0x84e8b0);
    /* Offline logon: slots 5, 214 and 215, pinned per build. */
    assert(jan->logon_state == 0x7612c0 && jan->can_offline == 0x720330 && jan->logon_offline == 0x81dad0);
    assert(sep->logon_state == 0x77e460 && sep->can_offline == 0x73cbb0 && sep->logon_offline == 0x8415d0);
    vtable[215] = (void *)(base + jan->logon_offline);
    assert(dock_method_is(base, &object, 215, jan->logon_offline));
    assert(!dock_method_is(base, &object, 215, sep->logon_offline));
    assert(!dock_method_is(base, &object, 214, jan->logon_offline));
    /* Friends: pinned for January (and 202611, below); September stays unpinned (feature off). */
    assert(jan->engine_friends == 0x943510 && jan->friend_count == 0x752d60 &&
           jan->friend_join_lobby == 0x81f0a0 && jan->friend_join_presence == 0x81f4f0);
    assert(!sep->engine_friends && !sep->friend_count && !sep->friend_invite && !sep->friend_join_lobby);
    vtable[13] = (void *)(base + jan->engine_friends);
    assert(dock_method_is(base, &object, 13, jan->engine_friends));
    assert(!dock_method_is(base, &object, 13, sep->engine_friends));
    /* The four IClientUserMap slots that differ between builds: the earlier builds keep
     * 181/182/214/215, the 202611 table has them one further on. */
    assert(jan->slot_subscribed == 181 && jan->slot_subscriptions == 182 &&
           jan->slot_can_offline == 214 && jan->slot_logon_offline == 215);
    assert(sep->slot_subscribed == 181 && sep->slot_subscriptions == 182 &&
           sep->slot_can_offline == 214 && sep->slot_logon_offline == 215);
    assert(nov->slot_subscribed == 182 && nov->slot_subscriptions == 183 &&
           nov->slot_can_offline == 215 && nov->slot_logon_offline == 216);
    /* 202611: every method is pinned, friends and the shared connection included. */
    const uintptr_t all[] = {
        nov->engine_user, nov->engine_result, nov->engine_manager,
        nov->logon, nov->logged_on, nov->connected, nov->cached, nov->select_account, nov->token,
        nov->running, nov->subscribed, nov->subscriptions, nov->launch, nov->install_dir,
        nov->ceg_request, nov->logon_state, nov->can_offline, nov->logon_offline,
        nov->engine_friends, nov->friend_count, nov->friend_by_index, nov->friend_state, nov->friend_name,
        nov->friend_game, nov->friend_presence, nov->friend_invite, nov->friend_join_lobby,
        nov->friend_join_presence, nov->persona_state, nov->set_persona_state, nov->request_user_info,
        nov->engine_shared, nov->shared_allocate, nov->shared_send};
    assert(sizeof all / sizeof all[0] == 34);
    for (unsigned i = 0; i < 34; ++i) {
        assert(all[i] > 0x1000 && all[i] < 0x1200000);
        for (unsigned k = 0; k < i; ++k) assert(all[k] != all[i]);
    }
    assert(nov->engine_user == 0x9aa4b0 && nov->launch == 0x874f20 && nov->ceg_request == 0x884890 &&
           nov->subscribed == 0x75d640 && nov->subscriptions == 0x7ba890 &&
           nov->can_offline == 0x764ef0 && nov->logon_offline == 0x877580 &&
           nov->engine_friends == 0x9a8850 && nov->engine_shared == 0x9a9b50 && nov->shared_send == 0x88d020);
    /* A 202611 method is accepted only at its own slot: the slot the earlier builds use for
     * the same method holds another one there, and the check refuses it. */
    void *user_table[217] = {0}; void **user = user_table;
    user_table[nov->slot_subscribed] = (void *)(base + nov->subscribed);
    user_table[nov->slot_subscriptions] = (void *)(base + nov->subscriptions);
    user_table[nov->slot_can_offline] = (void *)(base + nov->can_offline);
    user_table[nov->slot_logon_offline] = (void *)(base + nov->logon_offline);
    assert(dock_method_is(base, &user, nov->slot_subscribed, nov->subscribed));
    assert(dock_method_is(base, &user, nov->slot_subscriptions, nov->subscriptions));
    assert(dock_method_is(base, &user, nov->slot_can_offline, nov->can_offline));
    assert(dock_method_is(base, &user, nov->slot_logon_offline, nov->logon_offline));
    assert(!dock_method_is(base, &user, jan->slot_subscribed, nov->subscribed));
    assert(!dock_method_is(base, &user, jan->slot_subscriptions, nov->subscriptions));
    assert(!dock_method_is(base, &user, jan->slot_can_offline, nov->can_offline));
    assert(!dock_method_is(base, &user, jan->slot_logon_offline, nov->logon_offline));
    /* And the earlier builds' methods are not accepted in a 202611 table. */
    assert(!dock_method_is(base, &user, jan->slot_subscribed, jan->subscribed));
    assert(!dock_method_is(base, &user, nov->slot_subscribed, jan->subscribed));
    assert(!dock_method_is(base, &user, nov->slot_logon_offline, sep->logon_offline));
    vtable[13] = (void *)(base + nov->engine_friends);
    assert(dock_method_is(base, &object, 13, nov->engine_friends));
    assert(!dock_method_is(base, &object, 13, jan->engine_friends));
    vtable[13] = (void *)(base + jan->engine_friends);
    assert(!dock_method_is(base + 1, &object, 8, jan->engine_user));
    assert(!dock_method_is(base, NULL, 8, jan->engine_user));
    object = NULL;
    assert(!dock_method_is(base, &object, 8, jan->engine_user));
    puts("PASS: exact client selection, unknown/partial/changed hash rejection and mismatched method rejection; "
         "per-build slots; friends pinned for 202601 and 202611, not for 202609");
}
