/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright 2026 125hz
 * Madeira Converter Exception: see LICENSE-EXCEPTION.md
 * ml1860: exact, independently inspected Valve builds. Never select an ABI
 * from a date/version or interface presence alone. See docs/CLIENT_LAYOUTS.md.
 */
#include "client_layout.h"
#include <string.h>
static const struct dock_client_layout layouts[] = {
    {
        "caba4826aa3501039d095aee1843a6bfb270fb43a3ab4455b2d6733223579fee", 202609,
        0x972ff0, 0x970ba0, 0x970d30,
        0x8412f0, 0x736110, 0x729a20, 0x72ee00, 0x859860, 0x869f80,
        0x7324e0, 0x735670, 0x792860, 0x83f0f0, 0x758760,
        0x84e8b0,
        0x77e460, 0x73cbb0, 0x8415d0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        181, 182, 214, 215
    },
    {
        "71b391fe9f3e2006cbc81a5c75eef3eb4186012deabfdb2c8b7e8d4850ecf640", 202601,
        0x9450e0, 0x942d40, 0x942ed0,
        0x81d7f0, 0x719dc0, 0x70d170, 0x712af0, 0x8352d0, 0x8459b0,
        0x716040, 0x719320, 0x775440, 0x81b840, 0x73b930,
        0x82a8c0,
        0x7612c0, 0x720330, 0x81dad0,
        0x943510, 0x752d60, 0x7526f0, 0x7542b0, 0x753c20,
        0x753250, 0x754aa0, 0x812f10, 0x81f0a0, 0x81f4f0,
        0x768a20, 0x848460, 0x82e020,
        0x9447d0, 0x70a0b0, 0x832cb0,
        181, 182, 214, 215
    },
    {
        /* Valve's win64 client of 2026-11-13 (manifest version 1794536281). IClientUserMap has
         * OnSiteAssociationApproval inserted at slot 80, so the four slots at the end differ. */
        "669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b", 202611,
        0x9aa4b0, 0x9a8060, 0x9a81f0,
        0x8772a0, 0x75e0e0, 0x7513f0, 0x756c00, 0x88fcf0, 0x8a0450,
        0x75a320, 0x75d640, 0x7ba890, 0x874f20, 0x780950,
        0x884890,
        0x7a6490, 0x764ef0, 0x877580,
        0x9a8850, 0x797b70, 0x7974e0, 0x7990d0, 0x798a30,
        0x798060, 0x7998c0, 0x86c420, 0x878b90, 0x878ff0,
        0x7adc20, 0x8a32a0, 0x888020,
        0x9a9b50, 0x74e460, 0x88d020,
        182, 183, 215, 216
    }
};
const struct dock_client_layout *dock_client_layout(const char *sha256)
{
    if (!sha256) return NULL;
    for (unsigned i = 0; i < sizeof(layouts) / sizeof(layouts[0]); ++i)
        if (!strcmp(sha256, layouts[i].sha256)) return &layouts[i];
    return NULL;
}
bool dock_method_is(uintptr_t module, void *object, unsigned slot, uintptr_t rva)
{
    return object && *(void ***)object && module && rva &&
        (*(void ***)object)[slot] == (void *)(module + rva);
}
