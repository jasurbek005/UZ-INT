from aiogram import Router, F
from aiogram.filters import Command
from aiogram.types import Message, CallbackQuery
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup

from modules.phone.analyzer import analyze_phone
from bot.keyboards.main_menu import main_menu

router = Router()


class PhoneState(StatesGroup):
    waiting_number = State()


@router.callback_query(F.data == "phone")
async def phone_start(
    callback: CallbackQuery,
    state: FSMContext
):
    await callback.answer()
    await state.set_state(PhoneState.waiting_number)

    await callback.message.answer(
        "📱 SHERLOCK — Phone Intelligence\n"
        "━━━━━━━━━━━━━━━━━━━━\n\n"
        "Telefon raqamini xalqaro formatda yuboring.\n\n"
        "Namuna: +998 90 XXX XX XX\n\n"
        "Faqat texnik metadata tahlil qilinadi.\n"
        "Bekor qilish: /cancel"
    )


@router.message(Command("cancel"))
async def cancel_handler(
    message: Message,
    state: FSMContext
):
    await state.clear()

    await message.answer(
        "Tahlil bekor qilindi.",
        reply_markup=main_menu()
    )


@router.message(PhoneState.waiting_number, F.text)
async def phone_result(
    message: Message,
    state: FSMContext
):
    raw_number = message.text.strip()

    if len(raw_number) > 40:
        await message.answer(
            "❌ Telefon raqami juda uzun."
        )
        return

    result = analyze_phone(raw_number)

    if "error" in result:
        await message.answer(
            f"❌ {result['error']}\n"
            "Qaytadan kiriting yoki /cancel bosing."
        )
        return

    await state.clear()

    report = (
        "🕵️ SHERLOCK REPORT\n"
        "━━━━━━━━━━━━━━━━━━━━\n\n"
        "📱 TELEFON TAHLILI\n\n"
        f"├ Telefon: {result['international']}\n"
        f"├ Mamlakat/hudud: {result['country']}\n"
        f"├ Region: {result['region']}\n"
        f"├ Operator prefiksi: {result['carrier']}\n"
        f"├ Xalqaro kod: {result['country_code']}\n"
        f"├ Raqam turi: {result['type']}\n"
        f"├ Milliy format: {result['national']}\n"
        f"├ E.164: {result['e164']}\n"
        f"└ Vaqt zonasi: {result['timezone']}\n\n"
        "✅ Raqam formati valid\n"
        "📚 Manba: phonenumbers metadata\n\n"
        "ℹ️ Operator ma'lumoti eskirgan bo'lishi mumkin.\n"
        "Vaqt zonasi real joylashuvni bildirmaydi.\n"
        "Valid format raqam faol ekanini isbotlamaydi."
    )

    await message.answer(
        report,
        reply_markup=main_menu()
    )


@router.message(PhoneState.waiting_number)
async def invalid_input(message: Message):
    await message.answer(
        "Telefon raqamini matn shaklida yuboring."
    )
