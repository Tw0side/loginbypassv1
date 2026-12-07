import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab.db")

USERS = [
    ("alice", "Password123!", "student", 1),
    ("bob", "Password123!", "student", 2),
    ("admin", "Adm1nPass!", "admin", 1),
    ("demo", "123456", "student", 1),
    ("100001", "Password123!", "student", 1),
    ("100002", "Password123!", "student", 2),
]

PORTALS = [
    (1, "portal-a"),
    (2, "portal-b"),
]

NOTES = [
    (1, "A. Rahman", "Welcome to Web Application Security. Lab 4 (Input Validation) is due Friday."),
    (2, "M. Okafor", "Cloud Fundamentals: bring your laptop to the next lab."),
]


def seed():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    cur = db.cursor()

    cur.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            portal_id INTEGER NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE portals (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            portal_id INTEGER NOT NULL,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    cur.executemany("INSERT INTO portals (id, name) VALUES (?, ?)", PORTALS)
    cur.executemany(
        "INSERT INTO users (username, password_hash, role, portal_id) VALUES (?, ?, ?, ?)",
        USERS,
    )
    cur.executemany(
        "INSERT INTO notes (portal_id, author, body) VALUES (?, ?, ?)",
        NOTES,
    )

    db.commit()
    db.close()
    print("Seeded %s" % DB_PATH)


if __name__ == "__main__":
    seed()
