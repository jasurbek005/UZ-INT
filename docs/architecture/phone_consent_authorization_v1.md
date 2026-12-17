# SHERLOCK - Rozilik asosidagi avtorizatsiya

Versiya: 1.0
Bosqich: PH-03.3
Holati: Proposed
Baseline: 85d3963

## Maqsad

Telefon ma'lumotlariga kirish huquqini
tasdiqlangan egalik va aniq rozilik asosida
baholovchi xavfsizlik mexanizmini yaratish.

## Xavfsizlik talablari

CA-001: Deny-by-default.

CA-002: Validate requester identifier.

CA-003: Reject unverified subjects.

CA-004: Reject revoked subjects.

CA-005: Require matching subject identifiers.

CA-006: Require consent grantor to match
the verified subject owner.

CA-007: Require requester to match grantee.

CA-008: Require explicitly granted scope.

CA-009: Reject future verification timestamps.

CA-010: Reject future consent creation timestamps.

CA-011: Reject expired consent.

CA-012: Reject any revoked consent.

CA-013: Enforce maximum consent lifetime.

CA-014: Deny requests without consent.

CA-015: Reject invalid input types.

CA-016: Do not expose private data in decisions.

CA-017: Require trusted subject and consent records.

CA-018: Preserve all 556 regression tests.

## Vaqt siyosati

- Barcha vaqt qiymatlari UTC formatida.
- Joriy vaqt ishonchli tizim soatidan olinadi.
- Bitta qaror uchun yagona vaqt qiymati ishlatiladi.
- Rozilik created_at <= now < expires_at
  oralig'ida amal qilishi mumkin.
- verified_at qiymati kelajakda bo'lmasligi kerak.
- Rozilik tasdiqlash vaqtidan oldin
  yaratilgan bo'lmasligi kerak.
- revoked_at mavjud bo'lsa, ruxsat rad etiladi.
- Maksimal rozilik muddati: 30 kun.
- Avtomatik uzaytirish mavjud emas.

## Ishonch chegarasi

Authorization engine autentifikatsiya
mexanizmi hisoblanmaydi.

Telefon egasining haqiqiy egaligi alohida
ishonchli verifikatsiya orqali tasdiqlanadi.

Foydalanuvchi tomonidan yuborilgan VERIFIED
qiymati egalik tasdig'i sifatida qabul qilinmaydi.

Rozilik va subyekt yozuvlari kelajakdagi
ishonchli repository orqali olinishi kerak.

So'rovchi identifikatori autentifikatsiya
qilingan sessiyadan olinishi kerak.

Engine mustaqil ravishda telefon raqami,
kontakt teglari yoki shaxsiy ma'lumotlarni
qaytarmaydi.

## Dastlabki implementatsiya

Offline policy evaluation.

Faqat sintetik test ma'lumotlari.

Tashqi API mavjud emas.

Telegram integratsiyasi mavjud emas.

## Qaror siyosati

Har bir so'rov uchun bitta ConsentDecision
qaytariladi.

Barcha talablar bajarilgandagina
AUTHORIZED qarori qaytariladi.

Aks holda allowed=False.

Batafsil rad etish sabablari ichki
diagnostika uchun mo'ljallangan.

Tashqi foydalanuvchiga umumiy rad etish
xabari qaytarilishi kerak.

## Ma'lum cheklovlar

Avtorizatsiya qarori vaqtning muayyan
nuqtasidagi holatni ifodalaydi.

Qarordan keyin rozilik bekor qilinishi mumkin.

Ma'lumotlarni qaytarish vaqtida qayta
tekshirish va tranzaksion izchillik
service hamda repository qatlamlarida
amalga oshirilishi kerak.

## Acceptance criteria

- Valid authorized request succeeds.
- Invalid requests are denied.
- Unverified subjects are denied.
- Cross-user requests are denied.
- Invalid grantors are denied.
- Scope mismatch is denied.
- Future consent is denied.
- Expired consent is denied.
- Revoked consent is denied.
- Excessive consent lifetime is denied.
- Existing 556 tests remain passing.
