"""Manual-checkpoint Discord demo runner. No fraud decisions or evidence writes."""
import asyncio
import json
import os
import re
from pathlib import Path

import aiohttp
import discord
from discord import app_commands
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
PACK = json.loads((ROOT / 'scenarios.json').read_text(encoding='utf-8'))
SCENARIOS = {s['id']: s for s in PACK['scenarios']}
PATTERN = re.compile(r'\{\{([a-zA-Z0-9_.]+)\}\}')
GUILDS = {k: int(os.environ[f'GUILD_{k}_ID']) for k in ('A', 'B') if os.getenv(f'GUILD_{k}_ID')}
CHANNELS = {k: int(os.environ[f'CHANNEL_{k}_ID']) for k in GUILDS}
if os.getenv('SIM_MODE') != 'demo' or 'A' not in GUILDS:
    raise SystemExit('Set SIM_MODE=demo and configure guild/channel A.')
if 'B' in GUILDS and GUILDS['A'] == GUILDS['B']:
    raise SystemExit('Community B must be a separate demo guild.')


def bind(value, data):
    def lookup(key):
        result = data
        for part in key.split('.'):
            result = result[part]
        return result
    if isinstance(value, str):
        match = PATTERN.fullmatch(value)
        if match:
            return lookup(match[1])
        return PATTERN.sub(lambda m: str(lookup(m[1])), value)
    if isinstance(value, list):
        return [bind(v, data) for v in value]
    if isinstance(value, dict):
        return {k: bind(v, data) for k, v in value.items()}
    return value


def load_scenario(sid):
    data = json.loads((ROOT / 'fixtures.json').read_text(encoding='utf-8'))
    scenario = bind(SCENARIOS[sid], data)
    for step in scenario['steps']:
        if step.get('community', 'A') not in GUILDS:
            raise ValueError('Missing demo community configuration')
        for item in step.get('attachments', []):
            path = qr_path(data, item['fixture'])
            if not path.is_file():
                raise ValueError('Missing synthetic QR image')
    if sid == 'S07':
        if data['uncertain']['expected_verdict'] not in ('GRAY', 'YELLOW'):
            raise ValueError('Unexpected S07 test oracle')
    return scenario, data


def qr_path(data, key):
    path = (ROOT / data[key]['qr_image']).resolve()
    if not path.is_relative_to((ROOT / 'assets').resolve()):
        raise ValueError('QR must be in assets directory')
    return path


class Simulator(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default(), allowed_mentions=discord.AllowedMentions.none())
        self.tree = app_commands.CommandTree(self)
        self.state = None
        self.lock = asyncio.Lock()
        self.used_reports = set()

    async def setup_hook(self):
        self.http_session = aiohttp.ClientSession()
        for gid in GUILDS.values():
            guild = discord.Object(id=gid)
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)

    async def close(self):
        if hasattr(self, 'http_session'):
            await self.http_session.close()
        await super().close()

    async def send_npc(self, step, data):
        community = step.get('community', 'A')
        hook = discord.Webhook.from_url(os.environ[f'WEBHOOK_{community}_URL'], session=self.http_session)
        details = await hook.fetch()
        if details.channel_id != CHANNELS[community] or details.guild_id != GUILDS[community]:
            raise ValueError('Webhook outside allowed demo channel')
        files = [discord.File(qr_path(data, a['fixture'])) for a in step.get('attachments', [])]
        msg = await hook.send(step['text'], username=PACK['actors'][step['actor']]['display_name'], files=files,
                              wait=True, allowed_mentions=discord.AllowedMentions.none())
        return msg.id

    async def advance(self, interaction):
        state = self.state
        steps = state['scenario']['steps']
        while state['index'] < len(steps):
            step = steps[state['index']]
            kind = step['type']
            if kind == 'npc_message' and step['actor'] != 'fund_anchor':
                await asyncio.sleep(step.get('delay_ms', 0) / 1000)
                state['messages'][step['id']] = await self.send_npc(step, state['data'])
                state['index'] += 1
                continue
            if kind == 'npc_message':
                detail = 'Yêu cầu anchor thật đã đăng ký gửi lời thoại sau trong guild A:\n' + step['text']
            elif kind == 'user_action':
                detail = step['instruction_vi']
            elif kind == 'observe_guardian':
                ref = state['messages'].get(step['message_ref'])
                detail = f'Kiểm tra response/log Guardian thật cho message ID {ref}. Không suy ra Tier 0 chỉ vì bot im lặng.'
            else:
                detail = 'Kiểm tra kết quả SafeTransfer thật cho đúng fixture và context; không dùng verdict giả.'
            await interaction.followup.send(f"Bước {step['id']} ({kind}): {detail}\nSau khi kiểm tra, dùng `/demo_next` hoặc `/demo_stop` nếu blocked.", ephemeral=True)
            return
        await interaction.followup.send('Đã đi hết kịch bản. Đây không phải kết quả PASS; cần đối chiếu actual với test oracle.', ephemeral=True)
        self.state = None


bot = Simulator()


def is_control(interaction):
    return interaction.guild_id == GUILDS['A'] and interaction.channel_id == CHANNELS['A']


@bot.tree.command(name='demo', description='Start a synthetic FraudWave scenario')
@app_commands.choices(scenario=[app_commands.Choice(name=f"{s['id']} - {s['title_vi']}", value=s['id']) for s in PACK['scenarios']])
async def demo(interaction: discord.Interaction, scenario: str):
    if not is_control(interaction):
        return await interaction.response.send_message('Chỉ dùng trong kênh demo A.', ephemeral=True)
    await interaction.response.defer(ephemeral=True, thinking=True)
    async with bot.lock:
        if bot.state is not None:
            return await interaction.followup.send('Đã có session đang chạy.', ephemeral=True)
        try:
            s, data = load_scenario(scenario)
            if scenario == 'S05':
                key = (data['community_report']['bank'], data['community_report']['account_no'])
                if key in bot.used_reports:
                    raise ValueError('Use a fresh S05 fixture')
                bot.used_reports.add(key)
            bot.state = {'scenario': s, 'data': data, 'index': 0, 'messages': {}, 'owner': interaction.user.id}
            await bot.advance(interaction)
        except Exception as exc:
            bot.state = None
            await interaction.followup.send(f'BLOCKED ({type(exc).__name__}). Kiểm tra fixture, demo config và quyền webhook.', ephemeral=True)


@bot.tree.command(name='demo_next', description='Continue after a manually checked step')
async def demo_next(interaction: discord.Interaction):
    if not is_control(interaction):
        return await interaction.response.send_message('Sai kênh demo.', ephemeral=True)
    await interaction.response.defer(ephemeral=True, thinking=True)
    async with bot.lock:
        if not bot.state or bot.state['owner'] != interaction.user.id:
            return await interaction.followup.send('Không có session của bạn.', ephemeral=True)
        bot.state['index'] += 1
        try:
            await bot.advance(interaction)
        except Exception as exc:
            bot.state = None
            await interaction.followup.send(f'BLOCKED ({type(exc).__name__}).', ephemeral=True)


@bot.tree.command(name='demo_stop', description='Stop your demo session without modifying evidence')
async def demo_stop(interaction: discord.Interaction):
    if not is_control(interaction):
        return await interaction.response.send_message('Sai kênh demo.', ephemeral=True)
    await interaction.response.defer(ephemeral=True, thinking=True)
    async with bot.lock:
        if bot.state and bot.state['owner'] == interaction.user.id:
            bot.state = None
            return await interaction.followup.send('Session stopped. Evidence không bị xóa.', ephemeral=True)
        await interaction.followup.send('Không có session của bạn.', ephemeral=True)


if __name__ == '__main__':
    bot.run(os.environ['SIMULATOR_BOT_TOKEN'])
