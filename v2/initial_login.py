"""Initial administrator credentials for the native installer and readiness check."""
import getpass
import io
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import warnings

DEFAULT_USERNAME = "nocobase"


def valid_username(username):
    return re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,31}", username) is not None


def valid_password(password):
    return 8 <= len(password) <= 128 and password.isprintable() and bool(password.strip())


def read_login(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("Initial login must be a protected root-owned file")
        raw = stream.read(4097)
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise ValueError("Unexpected initial login file encoding") from None
    match = re.fullmatch(r"Username: ([^\n]+)\nPassword: ([^\n]+)\n", text)
    if not match or not valid_username(match[1]) or not valid_password(match[2]):
        raise ValueError("Unexpected initial login file")
    return match.groups()


def prompt(tty):
    while True:
        tty.write(f"Логин администратора [{DEFAULT_USERNAME}]: ")
        tty.flush()
        line = tty.readline()
        if not line:
            raise EOFError
        username = line.strip() or DEFAULT_USERNAME
        if valid_username(username):
            break
        tty.write("Введите от 2 до 32 латинских букв, цифр или _. Первый символ — буква.\n")
    while True:
        password = getpass.getpass("Пароль (Enter для генерации): ", stream=tty)
        if not password:
            return username, secrets.token_hex(24)
        if not valid_password(password):
            tty.write("Введите от 8 до 128 печатных символов.\n")
            continue
        if password == getpass.getpass("Повторите пароль: ", stream=tty):
            return username, password
        tty.write("Пароли не совпали. Попробуйте ещё раз.\n")


def main():
    try:
        tty = io.TextIOWrapper(io.FileIO("/dev/tty", "r+"), encoding="utf-8", line_buffering=True)
    except OSError:
        # Headless installation retains generated credentials.
        print(DEFAULT_USERNAME, secrets.token_hex(24), sep="\n")
        return
    with tty, warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            username, password = prompt(tty)
        except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
            sys.exit("Ввод данных администратора прерван.")
    print(username, password, sep="\n")


if __name__ == "__main__":
    main()
