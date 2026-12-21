/*
 * rg_map.h — CarPlay iAP2 ManeuverType -> Mazda HUD icon code (0x725c) mapping.
 *
 * SINGLE SOURCE OF TRUTH for the mapping. Calibration only ever edits this
 * table.
 *
 * ====================================================================
 * 2026-11-07 车上实测标定（包 7 取证，U 盘 rmspy-tmp.log）
 * ====================================================================
 * 已实测钉死：
 *
 *   HUD code  meaning       evidence
 *   --------  ------------  -------------------------------------------
 *      0      hide/clear    引导结束时 725c=00 + 725e=0 + 725d 全零
 *      2      LEFT          第 1 段 14:09:45–14:12:29（120→0 m）车主确认
 *                           左转；第 3、6 段同码复现（共 81 帧）
 *      3      RIGHT         第 2 段 14:12:31–14:13:02（400→180 m）与
 *                           第 5 段 14:13:51–14:14:21（300→5 m）车主均
 *                           确认右转，两个独立样本（共 50 帧）
 *
 * !! 旧表是反的 !!  旧版本按静态推断写的是 LEFT→1 / RIGHT→2，实测推翻。
 * 若按旧表组包，CarPlay 的左右箭头会全部镜像显示。
 *
 * 结构推断（反汇编 desai_mazda::updateCenInfo_Hud @0xbe87d4 的
 * "掩码 → 箭号" 映射链）—— **奇偶位分家**：
 *
 *   bit0 0x01 -> 1  ┐                      bit1 0x02 -> 3  ┐
 *   bit2 0x04 -> 2  ├ 偶数位 = 左族        bit3 0x08 -> 5  ├ 奇数位 = 右族
 *   bit4 0x10 -> 4  │  {1,2,4,11}          bit5 0x20 -> 9  ┘  {3,5,9}
 *   bit6 0x40 -> 11 ┘
 *
 * 2（左）落在 bit2、3（右）落在 bit1，与"偶=左 / 奇=右"完全吻合，
 * 因此 1/4/11 是左的变体、5/9 是右的变体。但**族内谁更"急"尚未标定**，
 * 所以本表一律退回已确认的 2 / 3，宁可退化成普通左右转，也不冒镜像的险。
 *
 * 仍未实测：1、4、5、8、9、11。
 *   8 = 直行 目前只有代码路径依据（updateCenInfo_Hud 的另一分支），
 *       本次行程没有直行引导样本，未获车上确认。
 *   其余码维持待定；后续行程抓到新样本再逐个回认。
 *
 * ====================================================================
 * 车道（0x725d）字节：**本表不涉及**
 * ====================================================================
 * 实测 8 字节定长帧，形态 [标志, 车道槽 x7]：标志 0x01 = 有效 / 0x00 = 清除，
 * 槽 0x00 = 空，本轮唯一见到的车道码是 0x16(=22)。语义未定，
 * 桥接层目前原样转发、不自行合成。详见 analysis-05 §7。
 *
 * iAP2 ManeuverType enum (analysis-02 §1.4).
 */
#ifndef RG_MAP_H
#define RG_MAP_H

#include <stdint.h>

/* ------------------------------------------------------------------ */
/* HUD icon codes (command 0x725c payload, 1 byte)                     */
/* ------------------------------------------------------------------ */

/* 实测确认 */
#define HUD_ICON_HIDE        0   /* confirmed on car */
#define HUD_ICON_LEFT        2   /* confirmed on car 2026-11-07 */
#define HUD_ICON_RIGHT       3   /* confirmed on car 2026-11-07 */

/* ------------------------------------------------------------------
 * 2026-11-07 更正（Muse analysis-07 / code1-verdict，WorkBuddy 已独立
 * 复算 21/21 跳转表 + 12/12 时钟表 + 写入链，全部属实）：
 *   SF_Lib_ChangeGuideCodeFromUGToSF @0x5940b0 把引擎 UG 机动码
 *   33..53 映射到 T 位；SF_Lib_ConvertDailDirToSFGuideCode @0x5941a0
 *   给出时钟扇区；updateCenInfo_Hud 再把 T 位换成 0x725c 码。
 * 旧注释按「偶位=左族」归类，其中码 1 是错的：bit0 是 12 点正前
 * 扇区 = 路口/分岔处明确直行，不是左类。以下仅更正注释，
 * **宏名、宏值、54 项数组一律未改**（本表仍只发 0/2/3/8）。
 * ------------------------------------------------------------------ */
#define HUD_ICON_LEFT_A      1   /* bit0 正前扇区：明确直行（UG33/36），非左族 */
#define HUD_ICON_LEFT_B      4   /* bit4 左前扇区（10-11 点，UG35/38/40/47） */
#define HUD_ICON_LEFT_C     11   /* bit6 左后扇区（7-8 点，UG44 sharp left） */
#define HUD_ICON_RIGHT_A     5   /* bit3 右前扇区（1-2 点，UG34/37/39/46） */
#define HUD_ICON_RIGHT_B     9   /* bit5 右后扇区（4-5 点，UG43 sharp right） */

/* 代码路径依据，无车上样本 */
#define HUD_ICON_STRAIGHT    1   /* v3func1 2026-11-14: 1 = straight-up arrow,
                                  * confirmed on car (probe1 f_006 + baseline
                                  * round). Code 8 draws NOTHING on this MCU
                                  * (probe1 f_008: sent 8/800m, screen blank),
                                  * so the old value made 31 of 54 rows blank.
                                  * RG_ICON_ROUNDABOUT is an alias of this
                                  * macro, so the 21 roundabout rows follow. */

/* ------------------------------------------------------------------
 * v3func3u (2026-11-15 22:55): codes proven by three on-car sweeps
 * (glyph-table-final-2026-11-15.md). Only these four are new here --
 * the sharp/slight family already existed as LEFT_B/LEFT_C/RIGHT_A/
 * RIGHT_B and turned out to match the measured glyphs exactly.
 * ------------------------------------------------------------------ */
#define HUD_ICON_UTURN        13  /* measured: U-turn, up -> bend left -> down.
                                   * Left-facing = the one China needs. Code 10
                                   * is the right-facing twin (unused here). */
#define HUD_ICON_ARRIVE       12  /* measured: chequered flag, no arrow.
                                   * Scan3 backfill @100 m, steady. */
#define HUD_ICON_ARRIVE_LEFT  97  /* measured: flag + left arrow (97/99 twin) */
#define HUD_ICON_ARRIVE_RIGHT 98  /* measured: flag + right arrow (98/100 twin) */
#define HUD_ICON_EXIT_LEFT    21  /* measured: crossroads + left branch */
#define HUD_ICON_EXIT_RIGHT   20  /* measured: crossroads + right branch */
/* v3func4c (2026-11-17, owner's ruling 21:40): code 7.
 * Shape (007.png, re-read 2026-11-17): a straight main-road stroke with a
 * right-hand exit fork branching up-right. It is NOT the "lane + right turn"
 * the 11-15 table called it, and it is not code 5 (plain slight-right arrow).
 * Evidence for putting OFF_RAMP here: same-junction A/B, same night --
 * the factory navi drew 7 at that exit while Apple's t=8 made us draw 5. */
#define HUD_ICON_FORK_RIGHT    7

/*
 * 环岛用哪个码完全没标定过。11 属左族，若当成环岛用，环岛会显示成
 * 一个向左的急弯/掉头箭头 —— 比"直行"更容易误导。默认退化成直行。
 * 若将来标定确认 11 就是环岛，把下面这行改成 11 即可。
 *
 * v3func3u: 38-60 已实测是"方向针"字形（环岛出口方向），但拿它当
 * "第 N 个出口"纯属猜语义 —— 留到 func4，等原车模拟导航 + hudcap
 * 抓包看到 navi 逐出口发什么码再落表。
 */
#define RG_ICON_ROUNDABOUT   HUD_ICON_STRAIGHT

/* ------------------------------------------------------------------ */
/* iAP2 ManeuverType values                                            */
/* ------------------------------------------------------------------ */
#define MT_NO_TURN                      0
#define MT_LEFT_TURN                    1
#define MT_RIGHT_TURN                   2
#define MT_STRAIGHT_AHEAD               3
#define MT_U_TURN                       4
#define MT_FOLLOW_ROAD                  5
#define MT_ENTER_ROUNDABOUT             6
#define MT_EXIT_ROUNDABOUT              7
#define MT_OFF_RAMP                     8
#define MT_ON_RAMP                      9
#define MT_ARRIVE_END_OF_NAVIGATION     10
#define MT_START_ROUTE                  11
#define MT_ARRIVE_AT_DESTINATION        12
#define MT_KEEP_LEFT                    13
#define MT_KEEP_RIGHT                   14
#define MT_ENTER_FERRY                  15
#define MT_EXIT_FERRY                   16
#define MT_CHANGE_FERRY                 17
#define MT_START_ROUTE_WITH_U_TURN      18
#define MT_U_TURN_AT_ROUNDABOUT         19
#define MT_LEFT_TURN_AT_END             20
#define MT_RIGHT_TURN_AT_END            21
#define MT_HIGHWAY_OFF_RAMP_LEFT        22
#define MT_HIGHWAY_OFF_RAMP_RIGHT       23
#define MT_ARRIVE_DESTINATION_LEFT      24
#define MT_ARRIVE_DESTINATION_RIGHT     25
#define MT_U_TURN_WHEN_POSSIBLE         26
#define MT_ARRIVE_END_OF_DIRECTIONS     27
/* 28..46: ROUNDABOUT_EXIT_1..19 */
#define MT_ROUNDABOUT_EXIT_FIRST        28
#define MT_ROUNDABOUT_EXIT_LAST         46
#define MT_SHARP_LEFT_TURN              47
#define MT_SHARP_RIGHT_TURN             48
#define MT_SLIGHT_LEFT_TURN             49
#define MT_SLIGHT_RIGHT_TURN            50
#define MT_CHANGE_HIGHWAY               51
#define MT_CHANGE_HIGHWAY_LEFT          52
#define MT_CHANGE_HIGHWAY_RIGHT         53
#define MT_NOT_SET                      255

/*
 * ManeuverType (0..53) -> HUD icon code.
 * Index = ManeuverType. 255 (NOT_SET) and out-of-range -> HUD_ICON_HIDE
 * handled by the caller.
 *
 * 策略：**只发已确认的码**。左族一律 2、右族一律 3，
 * 斜转/急转/靠边/匝道都退化成普通左右转 —— 至少方向是对的。
 * 等某个变体被实测钉死，再把对应行改成那个码，只改这一行。
 *
 * CALIBRATION EDIT POINT.
 */
static const uint8_t rg_maneuver_icon[54] __attribute__((used)) = {
    /*  0 NO_TURN                  */ HUD_ICON_STRAIGHT,
    /*  1 LEFT_TURN                */ HUD_ICON_LEFT,       /* confirmed */
    /*  2 RIGHT_TURN               */ HUD_ICON_RIGHT,      /* confirmed */
    /*  3 STRAIGHT_AHEAD           */ HUD_ICON_STRAIGHT,
    /*  4 U_TURN                   */ HUD_ICON_UTURN,       /* 掉头画左箭头；4/11 待标定 */
    /*  5 FOLLOW_ROAD              */ HUD_ICON_STRAIGHT,
    /*  6 ENTER_ROUNDABOUT         */ RG_ICON_ROUNDABOUT,
    /*  7 EXIT_ROUNDABOUT          */ RG_ICON_ROUNDABOUT,
    /*  8 OFF_RAMP                 */ HUD_ICON_FORK_RIGHT,  /* func4c: 5->7。同地点 A/B 实测取代 func4 的语义推断：
                                                             * 该高速出口苹果发 t=8、我们画 5，而原车同一岔口发 7
                                                             * （主路直行 + 右出口分岔，007.png 实证）。 */
    /*  9 ON_RAMP                  */ HUD_ICON_STRAIGHT,
    /* 10 ARRIVE_END_OF_NAVIGATION*/ HUD_ICON_ARRIVE, /* v3func3: 0 blanks the whole layer (guard step) */
    /* 11 START_ROUTE              */ HUD_ICON_STRAIGHT,   /* pseudo-step; normally skipped */
    /* 12 ARRIVE_AT_DESTINATION    */ HUD_ICON_ARRIVE, /* v3func3: temporary; see brief §4 */
    /* 13 KEEP_LEFT                */ HUD_ICON_LEFT_B,     /* func4: 2->4 左前扇区。车主定案(车道级靠左) */
    /* 14 KEEP_RIGHT               */ HUD_ICON_RIGHT_A,    /* func4: 3->5 右前扇区。与 13 对称 */
    /* 15 ENTER_FERRY              */ HUD_ICON_STRAIGHT,
    /* 16 EXIT_FERRY               */ HUD_ICON_STRAIGHT,
    /* 17 CHANGE_FERRY             */ HUD_ICON_STRAIGHT,
    /* 18 START_ROUTE_WITH_U_TURN  */ HUD_ICON_UTURN,
    /* 19 U_TURN_AT_ROUNDABOUT     */ 49, /* v3func6f (2026-12-21): 13->49 (0x31, 049.png + 6e Donghai verified CCW 6-o'clock roundabout U-turn) */
    /* 20 LEFT_TURN_AT_END         */ HUD_ICON_LEFT,
    /* 21 RIGHT_TURN_AT_END        */ HUD_ICON_RIGHT,
    /* 22 HIGHWAY_OFF_RAMP_LEFT    */ HUD_ICON_EXIT_LEFT,
    /* 23 HIGHWAY_OFF_RAMP_RIGHT   */ HUD_ICON_EXIT_RIGHT,
    /* 24 ARRIVE_DESTINATION_LEFT  */ HUD_ICON_ARRIVE_LEFT,
    /* 25 ARRIVE_DESTINATION_RIGHT */ HUD_ICON_ARRIVE_RIGHT,
    /* 26 U_TURN_WHEN_POSSIBLE     */ HUD_ICON_UTURN,
    /* 27 ARRIVE_END_OF_DIRECTIONS */ HUD_ICON_ARRIVE,
    /* 28 ROUNDABOUT_EXIT_1        */ RG_ICON_ROUNDABOUT,
    /* 29 ROUNDABOUT_EXIT_2        */ RG_ICON_ROUNDABOUT,
    /* 30 ROUNDABOUT_EXIT_3        */ RG_ICON_ROUNDABOUT,
    /* 31 ROUNDABOUT_EXIT_4        */ RG_ICON_ROUNDABOUT,
    /* 32 ROUNDABOUT_EXIT_5        */ RG_ICON_ROUNDABOUT,
    /* 33 ROUNDABOUT_EXIT_6        */ RG_ICON_ROUNDABOUT,
    /* 34 ROUNDABOUT_EXIT_7        */ RG_ICON_ROUNDABOUT,
    /* 35 ROUNDABOUT_EXIT_8        */ RG_ICON_ROUNDABOUT,
    /* 36 ROUNDABOUT_EXIT_9        */ RG_ICON_ROUNDABOUT,
    /* 37 ROUNDABOUT_EXIT_10       */ RG_ICON_ROUNDABOUT,
    /* 38 ROUNDABOUT_EXIT_11       */ RG_ICON_ROUNDABOUT,
    /* 39 ROUNDABOUT_EXIT_12       */ RG_ICON_ROUNDABOUT,
    /* 40 ROUNDABOUT_EXIT_13       */ RG_ICON_ROUNDABOUT,
    /* 41 ROUNDABOUT_EXIT_14       */ RG_ICON_ROUNDABOUT,
    /* 42 ROUNDABOUT_EXIT_15       */ RG_ICON_ROUNDABOUT,
    /* 43 ROUNDABOUT_EXIT_16       */ RG_ICON_ROUNDABOUT,
    /* 44 ROUNDABOUT_EXIT_17       */ RG_ICON_ROUNDABOUT,
    /* 45 ROUNDABOUT_EXIT_18       */ RG_ICON_ROUNDABOUT,
    /* 46 ROUNDABOUT_EXIT_19       */ RG_ICON_ROUNDABOUT,
    /* 47 SHARP_LEFT_TURN          */ HUD_ICON_LEFT_C,       /* 4 待标定 */
    /* 48 SHARP_RIGHT_TURN         */ HUD_ICON_RIGHT_B,      /* 5 待标定 */
    /* 49 SLIGHT_LEFT_TURN         */ HUD_ICON_LEFT_B,       /* 1 待标定 */
    /* 50 SLIGHT_RIGHT_TURN        */ HUD_ICON_RIGHT_A,      /* 3 已确认就是普通右转 */
    /* 51 CHANGE_HIGHWAY           */ HUD_ICON_STRAIGHT,
    /* 52 CHANGE_HIGHWAY_LEFT      */ HUD_ICON_LEFT_B,     /* v3func6c Item 1: 21->04 (海滨大道并入) */
    /* 53 CHANGE_HIGHWAY_RIGHT     */ HUD_ICON_RIGHT_A,    /* v3func6c Item 1: 20->05 默认; 含"匝道"/"去往"在 emit 分流到 07 */
};

static inline uint8_t rg_icon_for_type(uint8_t mtype)
{
    if (mtype < 54)
        return rg_maneuver_icon[mtype];
    return HUD_ICON_HIDE;   /* 255 NOT_SET and anything unknown */
}

#endif /* RG_MAP_H */
