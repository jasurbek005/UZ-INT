from aiogram.types import (
    InlineKeyboardMarkup,
    InlineKeyboardButton,
)


def main_menu():
    buttons = [
        [
            InlineKeyboardButton(
                text="📱 Telefon",
                callback_data="phone"
            ),
            InlineKeyboardButton(
                text="📧 Email",
                callback_data="email"
            ),
        ],
        [
            InlineKeyboardButton(
                text="👤 Username",
                callback_data="username"
            ),
            InlineKeyboardButton(
                text="🌐 IP manzil",
                callback_data="ip"
            ),
        ],
        [
            InlineKeyboardButton(
                text="🔗 Domen",
                callback_data="domain"
            ),
            InlineKeyboardButton(
                text="🛡 URL tahlili",
                callback_data="url"
            ),
        ],
        [
            InlineKeyboardButton(
                text="📁 Metadata",
                callback_data="metadata"
            ),
            InlineKeyboardButton(
                text="🔍 Threat Intel",
                callback_data="threat"
            ),
        ],
        [
            InlineKeyboardButton(
                text="📊 Hisobotlar",
                callback_data="reports"
            ),
            InlineKeyboardButton(
                text="ℹ️ Bot haqida",
                callback_data="about"
            ),
        ],
    ]

    return InlineKeyboardMarkup(
        inline_keyboard=buttons
    )
