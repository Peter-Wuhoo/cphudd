/*
 * iap2_rg_stubs.S — patch-site trampolines and blob entry routines.
 *
 * PATCH WORDS (each site: ONE word replaced, a relative branch — the
 * second stolen instruction stays in place but is never executed; the
 * entry routine replays both stolen instructions and branches back to
 * site+8):
 *
 *   P1 @0x3fb80:  b rg_entry_startid     (was: push {r3,r4,r5,lr})
 *   P3 @0x3ec30:  b rg_entry_accepted    (was: push {r4,r5,r6,r7,lr})
 *   P2 @0x3f888:  b rg_entry_append      (was: mov r0, r4)
 *
 * The branch offset is resolved at final link time, when the blob
 * section has its final vaddr inside the libiAP2 image (distance from
 * the sites to the appended segment is ~0x20000, far inside B's
 * +/-32 MB range).
 *
 * BASE COMPUTATION: every entry computes the DSO load base itself:
 *   base = (runtime address of the entry) - (link-time vaddr of entry)
 * using a literal-pool constant, so no dynamic relocation is needed.
 *
 * REGISTER DISCIPLINE (checked against the original code):
 *   P1: replay push saves {r3,r4,r5,lr}; r3/r4/r5 must be pristine at
 *       that point, so base computation uses r2 (free scratch) and ip.
 *       r0/r1 (handle, pkt) are saved/restored around the C call.
 *       Final jump uses r2 (the resumed body never reads r2 before
 *       writing it; r3 must stay 0 as the replay set it).
 *   P3: replay push saves {r4,r5,r6,r7,lr}; r3 is caller-saved scratch
 *       (body writes it at 0x3ec54 before any read), so r3 is used for
 *       base computation and the final jump. ip holds the base.
 *   P2: mid-function convergence point. r0/r1 are dead (the two stolen
 *       instructions overwrite both unconditionally), so r0 serves the
 *       base computation. r3 is dead in the resumed tail (field_setlen /
 *       link_PutPacketInSequence read r0/r1/r2 only, and r3 is not in
 *       the function epilogue's pop list), so r3 takes the final jump.
 *       lr and all live registers are pushed/popped around the C call.
 *       blob v2: rg_append_component takes (dst, base) — base rides in
 *       r1, copied from ip AFTER the push (the push stores ip, it does
 *       not clobber it). r4 (accumulated length) and r6 (payload) are
 *       callee-saved, so the C body's syscall clobber of r4/r5 is
 *       repaired by its own prologue; the hook sees them intact.
 */

    .arm
    .text

/* ---------------- P1: Device_StartIdentificationMessage ------------- */
    .global rg_entry_startid
    .type rg_entry_startid, %function
rg_entry_startid:
.Lbase1:
    mov     ip, pc                      /* ip = runtime(.Lbase1) + 8 */
    ldr     r2, =.Lbase1 + 8            /* link-time vaddr of the same */
    sub     ip, ip, r2                  /* ip = DSO load base */
    push    {r0, r1, r2, r3, ip, lr}    /* r3 saved too: the replayed push
                                           below must store the CALLER's
                                           original r3 (the stock function
                                           restores it at exit) — round 4
                                           Unicorn A1 caught the C call
                                           clobbering it before the replay.
                                           r2 pads the frame to an even
                                           register count (AAPCS SP
                                           8-alignment at the C call) */
    mov     r0, ip                      /* arg0 = base */
    ldr     r1, [sp]                    /* arg1 = original r0 (handle) */
    ldr     r2, [sp, #4]                /* arg2 = original r1 (pkt) */
    bl      rg_on_startid
    pop     {r0, r1, r2, r3, ip, lr}
    push    {r3, r4, r5, lr}            /* replay stolen instruction 1 */
    mov     r3, #0                      /* replay stolen instruction 2 */
    ldr     r2, =0x3fb88                /* return: site + 8 */
    add     pc, ip, r2

/* ---------------- P3: Device_IdentificationAcceptedMessage ---------- */
    .global rg_entry_accepted
    .type rg_entry_accepted, %function
rg_entry_accepted:
.Lbase3:
    mov     ip, pc
    ldr     r3, =.Lbase3 + 8
    sub     ip, ip, r3
    push    {r0, r1, ip, lr}
    mov     r0, ip
    ldr     r1, [sp]
    ldr     r2, [sp, #4]
    bl      rg_on_accepted
    pop     {r0, r1, ip, lr}
    push    {r4, r5, r6, r7, lr}        /* replay stolen instruction 1 */
    sub     sp, sp, #0x510              /* replay stolen instruction 2 */
    ldr     r3, =0x3ec38                /* return: site + 8 */
    add     pc, ip, r3

/* ---------------- P2: IdentificationInformation tail ---------------- */
    .global rg_entry_append
    .type rg_entry_append, %function
rg_entry_append:
.Lbase2:
    mov     ip, pc
    ldr     r0, =.Lbase2 + 8            /* r0 is dead at this site */
    sub     ip, ip, r0
    push    {r0, r1, r2, r3, ip, lr}    /* scratch save (r3 dead at this
                                           site; included for even count /
                                           AAPCS SP alignment); ip = base */
    add     r0, r6, r4                  /* dst = payload + accumulated len */
    mov     r1, ip                      /* arg2 = base (blob v2: the hook
                                           needs state for the counters;
                                           ip still holds it -- push did
                                           not touch ip) */
    bl      rg_append_component         /* returns bytes written (70) */
    add     r4, r4, r0                  /* r4 = new accumulated length */
    uxth    r4, r4
    pop     {r0, r1, r2, r3, ip, lr}
    mov     r0, r4                      /* replay stolen instruction 1 */
    add     r1, r6, #2                  /* replay stolen instruction 2 */
    ldr     r3, =0x3f890                /* return: site + 8 */
    add     pc, ip, r3

/* ------------- v3diag2b: after link_PutPacketInSequence (0x3f8a4) --- */
/* The identification message is COMPLETE and already queued at this    */
/* point, so this is the only site that can prove what the serialiser   */
/* actually emitted into the buffer. Steals ONE instruction             */
/* (`uxth r0,r0`), returns to 0x3f8a8.                                  */
/* r6 = payload base and r4 = accumulated length are both live and      */
/* callee-saved, so they survive the call; r3 is dead here (the next    */
/* instruction is the function epilogue).                               */
    .global rg_entry_ident_done
    .type rg_entry_ident_done, %function
rg_entry_ident_done:
    push    {r0, r1, r2, r3, ip, lr}    /* 24 B: 8-aligned at the C call */
.LbaseI:
    mov     ip, pc                      /* ip = runtime(.LbaseI) + 8 */
    ldr     r0, =.LbaseI + 8
    sub     ip, ip, r0                  /* ip = DSO load base */
    ldr     r0, =0x3f8a8
    add     r0, ip, r0                  /* r0 = runtime return address */
    str     r0, [sp, #16]               /* park it in the saved-ip slot */
    mov     r0, ip                      /* arg1 = base */
    mov     r1, r6                      /* arg2 = payload base (pl) */
    mov     r2, r4                      /* arg3 = accumulated length */
    bl      rg_on_ident_done
    ldr     r0, [sp, #0]
    ldr     r1, [sp, #4]
    ldr     r2, [sp, #8]
    ldr     lr, [sp, #20]
    ldr     ip, [sp, #16]               /* ip = return address */
    add     sp, sp, #24
    uxth    r0, r0                      /* replay stolen insn */
    mov     pc, ip

/* ------------- v3diag2c: connect the declaration lists (0x3f6ac) --- */
/* Steals ONE instruction (`ldr r0,[r5,#4]`) and returns to 0x3f6b0.
 *
 * WHY THIS SITE: r5 already holds [ctx+0x34] (set at 0x3f68c), and the
 * +0x34 / +0x3c null tests at 0x3f710 / 0x3f720 have NOT run yet. That
 * ordering is the whole point -- filling at P2 (0x3f888, the tail) would
 * only take effect on the NEXT session.
 *
 * r5 is callee-saved, so it survives the C call and the replay of
 * `ldr r0,[r5,#4]` is safe. r3 is not live at this point. */
    .global rg_entry_fillptr
    .type rg_entry_fillptr, %function
rg_entry_fillptr:
    push    {r0, r1, r2, r3, ip, lr}    /* 24 B: 8-aligned at the C call */
.LbaseF:
    mov     ip, pc                      /* ip = runtime(.LbaseF) + 8 */
    ldr     r0, =.LbaseF + 8
    sub     ip, ip, r0                  /* ip = DSO load base */
    ldr     r0, =0x3f6b0
    add     r0, ip, r0                  /* r0 = runtime return address */
    str     r0, [sp, #16]               /* park it in the saved-ip slot */
    mov     r0, ip                      /* arg1 = base */
    mov     r1, r5                      /* arg2 = [ctx+0x34] group */
    mov     r2, r8                      /* arg3 = ctx (set at 0x3f678,
                                         *  null-checked at 0x3f67c;
                                         *  callee-saved, so it is still
                                         *  live and unclobbered here) */
    bl      rg_fill_lists
    ldr     r0, [sp, #0]
    ldr     r1, [sp, #4]
    ldr     r2, [sp, #8]
    ldr     lr, [sp, #20]
    ldr     ip, [sp, #16]
    add     sp, sp, #24
    ldr     r0, [r5, #4]                /* replay stolen insn */
    mov     pc, ip

/* ------------- dispatcher trampoline for 0x5201/02/04 --------------- */
/* The dispatcher (iAP2GetReadyDataToHandle) calls the registered       */
/* callback as handler(handle_byte, pkt_plus_2) — it cannot supply the  */
/* DSO base that rg_handle needs for state access (round 4: file-scope  */
/* statics are addressed absolutely under -fno-pic, so the blob must    */
/* compute every address from the base). rg_register therefore stores   */
/* THIS trampoline's address in the callback table.                     */
    .global rg_dispatch
    .type rg_dispatch, %function
rg_dispatch:
.LbaseD:
    mov     ip, pc
    ldr     r3, =.LbaseD + 8
    sub     ip, ip, r3                  /* ip = DSO load base */
    push    {r0, r1, ip, lr}
    mov     r2, r1                      /* arg3 = pkt */
    ldr     r1, [sp]                    /* arg2 = handle (original r0) */
    mov     r0, ip                      /* arg1 = base */
    bl      rg_handle
    pop     {r0, r1, ip, lr}
    bx      lr

/* ------------- v3diag2k: IDAC mapping probe (0x3ecf0) --------------- */
/* Steals ONE instruction: `ldr r3,[r3,#4]` inside IdentificationAccepted.*/
/* On entry r3 = obj (the global object the CarPlay branch found non-null */
/* at 0x3ece8). We hand obj to C, which reads obj->[4] itself, then we    */
/* REPLAY the load and resume at 0x3ecf4 (`mov r0, r6`).                  */
/*                                                                        */
/* Read-only: nothing is written except our own counters. obj is proven   */
/* non-null by the branch immediately above, so the deref in C is the     */
/* same one the original code performs anyway.                            */
/*                                                                        */
/* 32-byte frame: the resume address and obj both have to survive the C   */
/* call. The site is patched with an unconditional `b`, so lr on entry is */
/* the CALLER's return address and must be preserved verbatim.            */
    .global rg_entry_idac
    .type rg_entry_idac, %function
rg_entry_idac:
    push    {r0, r1, r2, r3, ip, lr}    /* 24 B */
    sub     sp, sp, #8                   /* 32 B, 8-aligned */
.LbaseID:
    mov     ip, pc
    ldr     r0, =.LbaseID + 8
    sub     ip, ip, r0                   /* ip = DSO load base */
    ldr     r0, =0x3ecf4
    add     r0, ip, r0
    str     r0, [sp, #4]                 /* park resume point */
    str     r3, [sp, #0]                 /* park obj */
    mov     r0, ip                       /* arg1 = base */
    ldr     r1, [sp, #0]                 /* arg2 = obj */
    bl      rg_on_idac
    ldr     r0, [sp, #8]
    ldr     r1, [sp, #12]
    ldr     r2, [sp, #16]
    ldr     r3, [sp, #20]                /* obj */
    ldr     lr, [sp, #28]                /* caller's return address */
    ldr     ip, [sp, #4]                 /* resume point */
    add     sp, sp, #32
    ldr     r3, [r3, #4]                 /* replay: r3 = obj->[4] */
    bx      ip                           /* resume at 0x3ecf4 */

/* ------------- v3diag2i: callback-slot repair (0x19d64) ------------- */
/* Steals ONE instruction: `ldr r3,[r3,r2,lsl #2]` (fetch callback).   */
/* On entry r3 = callback array base, r2 = index, r4 = ctx.            */
/* We ask C to repair cbk[index] when the table id at that index is a  */
/* 0x52xx, then REPLAY the load so the dispatcher picks up the new     */
/* pointer immediately -- first frame delivered, not the second.       */
/*                                                                     */
/* Frame is 32 B, not 24: both the callback base AND the table pointer */
/* have to reach C, and r3 can only carry one. The two spare slots at  */
/* [sp+0]/[sp+4] hold them.                                            */
/*                                                                     */
/* The site is patched with an unconditional `b` (not `bl`), so lr on  */
/* entry is the DISPATCHER's return address -- it must be preserved and */
/* restored, and the resume to 0x19d68 is an explicit bx.              */
    .global rg_entry_cbk
    .type rg_entry_cbk, %function
rg_entry_cbk:
    push    {r0, r1, r2, r3, ip, lr}    /* 24 B */
    sub     sp, sp, #8                   /* 32 B, 8-aligned */
.LbaseCB:
    mov     ip, pc
    ldr     r0, =.LbaseCB + 8
    sub     ip, ip, r0                   /* ip = DSO load base */
    ldr     r0, =0x19d68
    add     r0, ip, r0                   /* r0 = resume point */
    str     r0, [sp, #4]                 /* park resume point */
    str     r3, [sp, #0]                 /* park callback array base */
    ldr     r3, [r4, #0x28]              /* r3 = table (arg4) */
    mov     r0, ip                       /* arg1 = base */
    ldr     r1, [sp, #0]                 /* arg2 = callback array */
    /* r2 = index (unchanged) */
    bl      rg_on_cbk
    ldr     r0, [sp, #8]
    ldr     r1, [sp, #12]
    ldr     r2, [sp, #16]                /* index, unchanged */
    ldr     r3, [sp, #20]                /* callback array */
    ldr     lr, [sp, #28]                /* dispatcher's return address */
    ldr     ip, [sp, #4]                 /* resume point */
    add     sp, sp, #32
    ldr     r3, [r3, r2, lsl #2]         /* replay: fetch callback */
    bx      ip                           /* resume at 0x19d68 */

/* ------------- v3diag2h: dispatcher tap (0x19d40) ------------------- */
/* Steals ONE instruction: `bl 0x14a5c` (the table lookup).            */
/* On entry r0 = the table this session dispatches against,            */
/* r1 = the inbound message id. We count the id and snapshot the table */
/* once, then RE-ISSUE THE CALL and return to 0x19d44 with r0 = index. */
/*                                                                     */
/* CRITICAL (Muse 2026-11-12, fatal bug in the first build):           */
/* the stolen instruction is a `bl`, so the lookup MUST be entered via */
/* a call, not a tail jump. The first version did                    */
/*     ldr lr,[sp,#20] ; add sp,#24 ; bx r2                            */
/* which handed the lookup the DISPATCHER's return address -- it came  */
/* straight back to the dispatcher's caller, skipping 0x19d44 onward   */
/* (index check, the sb+0x18 gate, the callback call) AND leaking one  */
/* stack frame. The very first inbound message would have wrecked      */
/* ipodservice. The byte-target check could not see this: it is an lr  */
/* SEMANTICS bug, not a jump-target bug.                              */
/*                                                                     */
/* Correct shape: blx the lookup (lr = next insn inside the trampoline,*/
/* discarded), then restore the dispatcher's lr and bx to 0x19d44 with */
/* r0 = index untouched. r2/r3 are reloaded by 0x19d44 onward, so the  */
/* callee-saved contract is satisfied.                                 */
    .global rg_entry_dispatch
    .type rg_entry_dispatch, %function
rg_entry_dispatch:
    push    {r0, r1, r2, r3, ip, lr}    /* 24 B: 8-aligned at the C call */
.LbaseDS:
    mov     ip, pc                      /* ip = runtime(.LbaseDS) + 8 */
    ldr     r2, =.LbaseDS + 8
    sub     ip, ip, r2                  /* ip = DSO load base */
    ldr     r2, =0x14a5c
    add     r2, ip, r2                  /* r2 = runtime lookup() */
    str     r2, [sp, #16]               /* park lookup in the saved-ip slot */
    ldr     r3, =0x19d44
    add     r3, ip, r3                  /* r3 = runtime resume point */
    str     r3, [sp, #12]               /* park it in the saved-r3 slot */
    /* ---- v3diag2j (2026-11-12, Muse: this was the 2i grey-screen bug) --
     * C signature is rg_on_dispatch(base, tab, msgid) -> r0=base, r1=tab,
     * r2=msgid. The 2i build assembled it as if there were FOUR args
     * (base, tab, msgid, msgid) and left r1 = msgid, so the C function
     * received tab = msgid (a small integer like 0x1D00) and did
     *     count = *(uint16_t *)tab;
     * i.e. dereferenced address 0x1D00 -- unmapped in ipodservice ->
     * SIGSEGV on the FIRST inbound control message of every session,
     * which is why CarPlay could never come up.
     * r1 must be overwritten LAST (r2 is loaded from it first). r3 is
     * arg4, unused by C, harmless either way. */
    mov     r2, r1                      /* arg3 = msgid  (r1 still holds it) */
    mov     r3, r1                      /* arg4 = msgid  (C ignores it) */
    mov     r1, r0                      /* arg2 = tab */
    mov     r0, ip                      /* arg1 = base */
    bl      rg_on_dispatch
    /* Re-issue the stolen call: r0 = table, r1 = msgid, both original. */
    ldr     r0, [sp, #0]
    ldr     r1, [sp, #4]
    ldr     r2, [sp, #16]
    blx     r2                          /* CALL the lookup, r0 = index */
    /* r0 = index. sp still holds our frame, so the dispatcher's lr is
     * still reachable -- restore it BEFORE dropping the frame. */
    ldr     r3, [sp, #12]               /* r3 = resume point 0x19d44 */
    ldr     lr, [sp, #20]               /* dispatcher's return address */
    add     sp, sp, #24
    bx      r3                          /* resume at 0x19d44 with r0 = index */

/* ------------- S1: MsgTab_PutIdentifers entry (0x1aea8) -------------- */
/* Serialisation-time snapshot. Steals ONE instruction (`ldrh r3,[r2]`),
 * returns to 0x1aeac. r0..r3 are all live here, so the return address
 * rides in the saved ip slot (ip is r12 = scratch, never live across a
 * call, and the resumed body does not read it before writing). */
    .global rg_entry_putident
    .type rg_entry_putident, %function
rg_entry_putident:
    push    {r0, r1, r2, r3, ip, lr}    /* 24 B: 8-aligned at the C call */
.LbaseP:
    mov     ip, pc                      /* ip = runtime(.LbaseP) + 8 */
    ldr     r0, =.LbaseP + 8
    sub     ip, ip, r0                  /* ip = DSO load base */
    ldr     r0, =0x1aeac
    add     r0, ip, r0                  /* r0 = runtime return address */
    str     r0, [sp, #16]               /* park it in the saved-ip slot */
    mov     r0, ip                      /* arg1 = base */
    mov     r1, r2                      /* arg2 = table pointer (orig r2) */
    bl      rg_on_putident
    ldr     r0, [sp, #0]
    ldr     r1, [sp, #4]
    ldr     r2, [sp, #8]
    ldr     lr, [sp, #20]
    ldr     ip, [sp, #16]               /* ip = return address */
    add     sp, sp, #24
    ldrh    r3, [r2]                    /* replay stolen insn 1 */
    mov     pc, ip

/* ------------- S2: iAP2TimerRunTick entry (0x18c34) ----------------- */
/* Link-timer tick: the host's own periodic point, so the resubscribe
 * cadence costs nothing when the link is idle and never runs on the
 * identification critical path. Steals ONE instruction (`ldr r3,[r1]`),
 * returns to 0x18c38. r0 is LIVE here (it is the argument to the
 * bl at 0x18c54), so it is saved and restored like the rest. */
    .global rg_entry_tick
    .type rg_entry_tick, %function
rg_entry_tick:
    push    {r0, r1, r2, r3, ip, lr}
.LbaseT:
    mov     ip, pc                      /* ip = runtime(.LbaseT) + 8 */
    ldr     r0, =.LbaseT + 8
    sub     ip, ip, r0
    ldr     r0, =0x18c38
    add     r0, ip, r0
    str     r0, [sp, #16]
    mov     r0, ip                      /* arg1 = base */
    bl      rg_on_tick
    ldr     r0, [sp, #0]
    ldr     r1, [sp, #4]
    ldr     r2, [sp, #8]
    ldr     lr, [sp, #20]
    ldr     ip, [sp, #16]
    add     sp, sp, #24
    ldr     r3, [r1]                    /* replay stolen insn 1 */
    mov     pc, ip

    .ltorg
