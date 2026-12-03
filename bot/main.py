import asyncio
import logging
import os

from pathlib import Path
from dotenv import load_dotenv
from aiogram import Bot, Dispatcher
from aiogram.types import BotCommand

from bot.handlers.start import router
from bot.handlers.phone import router as phone_router
from bot.handlers.email import router as email_router

ROOT = Path(__file__).resolve().parents[1]

load_dotenv(ROOT / ".env")

logging.basicConfig(level=logging.WARNING)


async def main():
    token = os.getenv("BOT_TOKEN")

    if not token:
        raise RuntimeError("BOT_TOKEN not found")

    dp = Dispatcher()
    dp.include_router(router)
    dp.include_router(phone_router)
    dp.include_router(email_router)

    async with Bot(token=token) as bot:

        await bot.set_my_commands([
            BotCommand(
                command="start",
                description="Botni boshlash"
            ),
            BotCommand(
                command="menu",
                description="Asosiy menyu"
            ),
        ])

        me = await bot.get_me()

        print("=== SHERLOCK STARTED ===")
        print("Bot:", me.username)
        print("Version: 0.1.0 Alpha")
        print("Status: ONLINE")

        await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
