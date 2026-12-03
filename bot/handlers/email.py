import asyncio

from aiogram import Router, F
from aiogram.types import Message, CallbackQuery
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup

from modules.email.analyzer import analyze_email
from bot.keyboards.main_menu import main_menu

router = Router()


class EmailState(StatesGroup):
    waiting_email = State()


@router.callback_query(F.data == "email")
async def email_start(
    callback: CallbackQuery,
    state: FSMContext
):
    await callback.answer()
    await state.set_state(EmailState.waiting_email)

    await callback.message.answer(
        "📧 SHERLOCK — Email Intelligence\n"
        "━━━━━━━━━━━━━━━━━━━━\n\n"
        "Email manzilini yuboring.\n\n"
        "Namuna: test@gmail.com\n\n"
        "Ochiq DNS va texnik metadata tahlili.\n"
        "Bekor qilish: /cancel"
    )


@router.message(EmailState.waiting_email, F.text)
async def email_result(
    message: Message,
    state: FSMContext
):
    raw_email = message.text.strip()

    if len(raw_email) > 254:
        await message.answer(
            "❌ Email manzili juda uzun."
        )
        return

    result = await asyncio.to_thread(
        analyze_email,
        raw_email
    )

    if "error" in result:
        await message.answer(
            f"❌ {result['error']}\n"
            "Qaytadan kiriting yoki /cancel bosing."
        )
        return

    await state.clear()

    mx = "\n".join(
        f"• {record[:150]}"
        for record in result["mx_records"][:10]
    ) or "Topilmadi"

    spf = "\n".join(
        record[:300]
        for record in result["spf_records"][:2]
    ) or "Topilmadi"

    dmarc = "\n".join(
        record[:300]
        for record in result["dmarc_records"][:2]
    ) or "Topilmadi"

    disposable = (
        "Ha"
        if result["disposable_list_match"]
        else "Ro'yxatda topilmadi"
    )

    warnings = list(result["warnings"])

    for record in result["dmarc_records"]:
        fields = [
            part.strip().lower()
            for part in record.split(";")
        ]

        if "p=none" in fields:
            warnings.append(
                "DMARC monitoring rejimida (p=none)."
            )

    warning_text = "\n".join(
        f"⚠️ {item}" for item in warnings
    ) or "Qo'shimcha ogohlantirish yo'q."

    report = (
        "🕵️ SHERLOCK REPORT\n"
        "━━━━━━━━━━━━━━━━━━━━\n\n"
        "📧 EMAIL INTELLIGENCE\n\n"
        f"├ Email: {result['email']}\n"
        f"├ Domen: {result['domain']}\n"
        "├ Format: Valid\n"
        f"├ MX: {result['mx_status']}\n"
        f"├ TXT: {result['spf_status']}\n"
        f"├ DMARC: {result['dmarc_status']}\n"
        f"└ Vaqtinchalik email: {disposable}\n\n"
        f"📡 MX SERVERLARI\n{mx}\n\n"
        f"🛡 SPF\n{spf}\n\n"
        f"🔐 DMARC\n{dmarc}\n\n"
        f"📋 XAVFSIZLIK TAHLILI\n{warning_text}\n\n"
        "📚 Manba: ochiq DNS yozuvlari\n\n"
        "ℹ️ Email formati valid bo'lishi akkaunt "
        "mavjudligini isbotlamaydi."
    )

    await message.answer(
        report[:4000],
        reply_markup=main_menu()
    )


@router.message(EmailState.waiting_email)
async def invalid_input(message: Message):
    await message.answer(
        "Email manzilini matn shaklida yuboring."
    )
