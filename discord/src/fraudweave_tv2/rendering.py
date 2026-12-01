from __future__ import annotations

import discord

from fraudweave_tv2.contracts import ScreeningResponse, TransferRiskResponse

VERDICT_LABELS = {
    "red": "ĐỎ — Dừng giao dịch",
    "amber": "VÀNG — Cần xác minh",
    "grey": "XÁM — Chưa đủ dữ liệu",
    "green": "XANH — Theo kết quả kiểm tra",
}
ACTION_LABELS = {
    "cancel": "Không tiếp tục giao dịch này.",
    "verify_by_call": "Hãy xác minh qua số điện thoại/kênh chính thức trước.",
    "proceed": "Có thể tiếp tục theo khuyến nghị của hệ thống.",
}


def transfer_embed(result: TransferRiskResponse) -> discord.Embed:
    details = [item.message_vi for item in result.contradictions if item.message_vi]
    description = "\n\n".join(details) if details else ACTION_LABELS[result.recommended_action]
    embed = discord.Embed(
        title=VERDICT_LABELS[result.verdict],
        description=description[:4000],
        color={
            "red": discord.Color.red(),
            "amber": discord.Color.orange(),
            "grey": discord.Color.light_grey(),
            "green": discord.Color.green(),
        }[result.verdict],
    )
    if result.recipient is not None:
        embed.add_field(
            name="Người nhận",
            value=f"{result.recipient.bank_short} · {result.recipient.account_masked}",
            inline=False,
        )
    if result.reason_codes:
        embed.add_field(
            name="Mã lý do",
            value=", ".join(result.reason_codes)[:1000],
            inline=False,
        )
    if result.demo_data_used:
        embed.add_field(name="Chế độ dữ liệu", value="Demo — có dữ liệu mô phỏng", inline=False)
    embed.set_footer(text=ACTION_LABELS[result.recommended_action])
    return embed


def guardian_embed(result: ScreeningResponse) -> discord.Embed:
    descriptions = [item.message_vi for item in result.contradictions if item.message_vi]
    description = "\n\n".join(descriptions) if descriptions else "Guardian yêu cầu kiểm tra thêm."
    return discord.Embed(
        title=f"Guardian · Cảnh báo mức {result.tier}",
        description=description[:4000],
        color=discord.Color.blurple(),
    )


def warning_action(tier: int) -> str:
    if tier == 0:
        return "silent"
    if tier == 1:
        return "moderator"
    if tier == 2:
        return "reply"
    if tier == 3:
        return "delete_and_reply"
    raise ValueError("Guardian tier must be between 0 and 3")
