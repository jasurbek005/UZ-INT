from aiogram import Router, F
from aiogram.fsm.context import FSMContext
from aiogram.filters import CommandStart, Command
from aiogram.types import Message, CallbackQuery

from bot.keyboards.main_menu import main_menu

router = Router()

WELCOME = (
    "🕵️ SHERLOCK\n"
    "━━━━━━━━━━━━━━━━━━━━\n"
    "Cyber Intelligence Platform\n\n"
    "🔐 OSINT & Cybersecurity\n"
    "📡 Threat Intelligence\n"
    "🔎 Digital Footprint Analysis\n\n"
    "Versiya: 0.1.0 Alpha\n\n"
    "Kerakli modulni tanlang:"
)


@router.message(CommandStart())
@router.message(Command("menu"))
async def start_handler(message: Message, state: FSMContext):
    await state.clear()
    await message.answer(
        WELCOME,
        reply_markup=main_menu()
    )


@router.callback_query(F.data == "about")
async def about_handler(callback: CallbackQuery):
    await callback.answer()

    await callback.message.answer(
        "🕵️ Sherlock — UZ-INT\n\n"
        "OSINT va kiberxavfsizlik platformasi.\n"
        "Versiya: 0.1.0 Alpha\n\n"
        "Faqat qonuniy va ruxsatli "
        "xavfsizlik tahlillari uchun."
    )


@router.callback_query(
    F.data.in_({
        "email", "username",
        "ip", "domain", "url",
        "metadata", "threat", "reports"
    })
)
async def module_handler(callback: CallbackQuery):
    await callback.answer(
        "Modul ishlab chiqilmoqda.",
        show_alert=True
    )
