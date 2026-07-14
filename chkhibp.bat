@echo off
REM ใช้ Python รัน chkhibp.py จริง ๆ (%~dp0 = path ของ bat นี้)
REM หลักการ: SHA-1 hash รหัสผ่าน → ส่ง 5 ตัวแรกไป HIBP API (K-anonymity) → เทียบ hash ที่เหลือที่เครื่อง
REM NordPass Top 200: ดึงผ่าน API live จาก nordpass.com, cache ไว้ที่ worst200_cache.json
python "%~dp0chkhibp.py" %*
