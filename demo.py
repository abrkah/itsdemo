
#!/usr/bin/env python3
"""
OWASP A10:2025 - Group 10
Mishandling of Exceptional Conditions
University of Salzburg - IT Security Pro Seminar

All customer information is fictional.
Run: python3 demo.py all
"""

import logging
import sqlite3
import sys
from contextlib import closing


# ==========================================
# LOGGING CONFIGURATION
# ==========================================

logging.basicConfig(
    filename="a10_demo.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)


def heading(title):
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


def pause():
    input("\nPress Enter to continue...")


def next_demo(number):

    while True:

        choice = input(
            f"\nType 'next' to proceed to Demo {number}: "
        ).strip().lower()

        if choice == "next":
            return

        print("Please type 'next'.")


# ==========================================
# DEMO 1: FAIL OPEN VS FAIL CLOSED
# ==========================================

def authenticate(email, password, online):

    if not online:

        raise ConnectionError(
            "Authentication service unavailable"
        )

    return (
        email == "alice@example.com"
        and password == "Alice123"
    )


def show_user_list():

    users = [
        ("Alice", "alice@example.com", 400),
        ("Bob", "bob@example.com", 200),
        ("Charlie", "charlie@example.com", 1500),
        ("David", "david@example.com", 850)
    ]

    print("\n--- REGISTERED USERS ---")
    print("-" * 60)

    print(
        f"{'Name':<12}"
        f"{'Email':<30}"
        f"{'Balance'}"
    )

    print("-" * 60)

    for name, email, balance in users:

        print(
            f"{name:<12}"
            f"{email:<30}"
            f"EUR {balance}"
        )

    print("-" * 60)


def fail_open_demo():

    heading("DEMO 1 - FAIL OPEN (CWE-636)")

    # Authentication service is offline
    # for both cases.

    online = False

    print("Registered demo credentials:")
    print("Email: alice@example.com")
    print("Correct password: Alice123")

    # --------------------------------------
    # CASE 1: VULNERABLE APPLICATION
    # --------------------------------------

    heading("CASE 1 - VULNERABLE APPLICATION")

    print("Authentication service: OFFLINE")

    email = input("\nEmail: ")
    password = input("Password: ")

    try:

        allowed = authenticate(
            email,
            password,
            online
        )

    except ConnectionError:

        # VULNERABLE: FAIL OPEN

        allowed = True

    if allowed:

        print("\nACCESS GRANTED")

        show_user_list()

    else:

        print("\nACCESS DENIED")

    input(
        "\nPress Enter to test the fixed application..."
    )

    # --------------------------------------
    # CASE 2: FIXED APPLICATION
    # --------------------------------------

    heading("CASE 2 - FIXED APPLICATION")

    print("Authentication service: OFFLINE")

    email = input("\nEmail: ")
    password = input("Password: ")

    try:

        allowed = authenticate(
            email,
            password,
            online
        )

    except ConnectionError as error:

        # SECURE: FAIL CLOSED

        allowed = False

        logging.error(
            "Authentication unavailable. "
            "Access denied: %s",
            error
        )

    if allowed:

        print("\nACCESS GRANTED")

        show_user_list()

    else:

        print("\nACCESS DENIED")

    heading("DEMO 1 COMPLETED")


# ==========================================
# DEMO 2: SENSITIVE ERROR DISCLOSURE
# ==========================================

def error_leak_demo():

    heading(
        "DEMO 2 - SENSITIVE ERROR DISCLOSURE (CWE-209)"
    )

    print("Customer search application")

    value = input(
        "\nEnter a search term "
        "(type a single quote ' to trigger the error): "
    )

    # Create a temporary SQLite database

    with closing(sqlite3.connect(":memory:")) as db:

        db.execute("""
            CREATE TABLE customers (
                id INTEGER,
                name TEXT,
                email TEXT
            )
        """)

        db.executemany(
            "INSERT INTO customers VALUES (?, ?, ?)",
            [
                (1, "Alice", "alice@example.com"),
                (2, "Bob", "bob@example.com"),
                (3, "Charlie", "charlie@example.com"),
                (4, "David", "david@example.com")
            ]
        )

        # Intentionally vulnerable query
        # for local educational demonstration.

        query = (
            "SELECT * FROM customers WHERE name = '"
            + value + "'"
        )

        # ----------------------------------
        # CASE 1: VULNERABLE APPLICATION
        # ----------------------------------

        print("\n--- VULNERABLE APPLICATION ---")

        try:

            rows = db.execute(query).fetchall()

            print("Search completed.")
            print("Rows found:", len(rows))

        except sqlite3.Error as error:

            print("\nVULNERABLE USER RESPONSE:")

            print("DatabaseError:", error)
            print("Query:", query)
            print("Table: customers")
            print("Columns: id, name, email")

            print(
                "\nInternal database information "
                "has been exposed."
            )

        input(
            "\nPress Enter to test the fixed application..."
        )

        # ----------------------------------
        # CASE 2: FIXED ERROR HANDLING
        # ----------------------------------

        print("\n--- FIXED APPLICATION ---")

        try:

            rows = db.execute(query).fetchall()

            print("Search completed.")
            print("Rows found:", len(rows))

        except sqlite3.Error as error:

            print("\nFIXED USER RESPONSE:")

            print(
                "We could not complete your request."
            )

            print("Please try again later.")
            print("Reference: ERR-1042")

            logging.error(
                "ERR-1042: Database search failed: %s",
                type(error).__name__
            )

            print(
                "\nDiagnostic information was written "
                "to a10_demo.log."
            )

        # ----------------------------------
        # PARAMETERIZED QUERY
        # ----------------------------------

        input(
            "\nPress Enter to demonstrate "
            "the parameterized query..."
        )

        print("\n--- PARAMETERIZED QUERY ---")

        rows = db.execute(
            "SELECT * FROM customers WHERE name = ?",
            (value,)
        ).fetchall()

        print("Query completed safely.")
        print("Rows found:", len(rows))

        print(
            "\nUser input is treated as data, "
            "not as SQL instructions."
        )

    heading("DEMO 2 COMPLETED")


# ==========================================
# DEMO 3: INTERRUPTED PAYMENT AND ROLLBACK
# ==========================================

def make_accounts():

    # Autocommit mode

    db = sqlite3.connect(
        ":memory:",
        isolation_level=None
    )

    db.execute("""
        CREATE TABLE accounts (
            name TEXT PRIMARY KEY,
            balance INTEGER NOT NULL
            CHECK(balance >= 0)
        )
    """)

    db.executemany(
        "INSERT INTO accounts VALUES (?, ?)",
        [
            ("Alice", 400),
            ("Bob", 200)
        ]
    )

    return db


def balances(db):

    values = dict(
        db.execute(
            "SELECT name, balance FROM accounts"
        )
    )

    return values["Alice"], values["Bob"]


def show_balances(db, label):

    alice, bob = balances(db)

    print(f"\n{label}")
    print("-" * 40)

    print(f"Alice: EUR {alice}")
    print(f"Bob:   EUR {bob}")
    print(f"Total: EUR {alice + bob}")

    print("-" * 40)


# ==========================================
# INTERACTIVE TRANSFER AMOUNT
# ==========================================

def enter_amount():

    while True:

        try:

            amount = int(
                input("\nEnter transfer amount (EUR): ")
            )

            if 0 < amount <= 400:

                return amount

            print(
                "Invalid amount. "
                "Enter a value between 1 and 400."
            )

        except ValueError:

            print(
                "Invalid input. "
                "Please enter a whole number."
            )


# ==========================================
# EXECUTE TRANSFER
# ==========================================

def transfer(db, amount, fixed):

    try:

        if fixed:

            # Begin a real database transaction

            db.execute("BEGIN")

            print("\nDatabase transaction started.")

        # STEP 1: Deduct the amount from Alice

        db.execute(
            """
            UPDATE accounts
            SET balance = balance - ?
            WHERE name = ?
            """,
            (amount, "Alice")
        )

        print(
            f"\nEUR {amount} deducted from Alice."
        )

        # Show intermediate account balances

        show_balances(
            db,
            "BALANCES AFTER DEDUCTION"
        )

        # STEP 2: Simulate network failure

        print("\nProcessing payment...")
        print("Connecting to payment service...")

        raise ConnectionError(
            "Network failure before crediting Bob"
        )

    except (ConnectionError, sqlite3.Error) as error:

        print("\nTRANSFER FAILED")
        print("Error:", error)

        if fixed:

            # SECURE: Roll back incomplete changes

            db.rollback()

            print("\nROLLBACK SUCCESSFUL")

            print(
                "Incomplete transaction has been undone."
            )

            print(
                f"EUR {amount} restored to Alice."
            )

            logging.warning(
                "Transfer of EUR %s failed. "
                "Rollback executed: %s",
                amount,
                error
            )

        else:

            # VULNERABLE: No rollback

            print("\nNO ROLLBACK PERFORMED")

            print(
                "The deducted amount was not restored."
            )

            print(
                f"EUR {amount} missing from the accounts."
            )

            logging.warning(
                "Transfer of EUR %s failed "
                "without rollback: %s",
                amount,
                error
            )


# ==========================================
# INTERACTIVE PAYMENT DEMONSTRATION
# ==========================================

def payment_demo():

    heading(
        "DEMO 3 - INTERRUPTED PAYMENT / ATOMICITY"
    )

    print("Banking payment application")

    # --------------------------------------
    # CASE 1: VULNERABLE APPLICATION
    # --------------------------------------

    heading("CASE 1 - VULNERABLE APPLICATION")

    with closing(make_accounts()) as db:

        show_balances(
            db,
            "INITIAL BALANCES"
        )

        print("\n--- MONEY TRANSFER ---")

        print("Sender: Alice")
        print("Receiver: Bob")
        print("Available balance: EUR 400")

        # User submits the transfer amount

        amount = enter_amount()

        print(
            f"\nTransferring EUR {amount} "
            "from Alice to Bob..."
        )

        # Execute vulnerable transfer

        transfer(
            db,
            amount,
            fixed=False
        )

        show_balances(
            db,
            "FINAL BALANCES"
        )

        # Verify the inconsistent database state

        assert balances(db) == (
            400 - amount,
            200
        )

        print("\n--- TRANSFER RESULT ---")

        print("Transfer status: FAILED")
        print("Rollback: NOT PERFORMED")

        print(
            f"Money missing: EUR {amount}"
        )

        print("DATA INTEGRITY VIOLATION")

    input(
        "\nPress Enter to test the fixed application..."
    )

    # --------------------------------------
    # CASE 2: FIXED APPLICATION
    # --------------------------------------

    heading("CASE 2 - FIXED APPLICATION")

    with closing(make_accounts()) as db:

        show_balances(
            db,
            "INITIAL BALANCES"
        )

        print("\n--- MONEY TRANSFER ---")

        print("Sender: Alice")
        print("Receiver: Bob")
        print("Available balance: EUR 400")

        # User submits the transfer amount again

        amount = enter_amount()

        print(
            f"\nTransferring EUR {amount} "
            "from Alice to Bob..."
        )

        # Execute secure transfer

        transfer(
            db,
            amount,
            fixed=True
        )

        show_balances(
            db,
            "FINAL BALANCES AFTER ROLLBACK"
        )

        # Verify that original balances
        # have been restored

        assert balances(db) == (400, 200)

        print("\n--- TRANSFER RESULT ---")

        print("Transfer status: FAILED")
        print("Rollback: SUCCESSFUL")
        print("Money missing: EUR 0")

        print("DATA INTEGRITY PROTECTED")

    heading("DEMO 3 COMPLETED")


# ==========================================
# RUN ALL DEMONSTRATIONS
# ==========================================

def run_all():

    heading("OWASP A10:2025 - GROUP 10")

    print("Mishandling of Exceptional Conditions")
    print("University of Salzburg")
    print("IT Security Pro Seminar")

    print("\nLocal educational demonstration.")
    print("All customer information is fictional.")
    print("No external systems are used.")

    print("\nDEMONSTRATION PLAN:")

    print("1. Fail Open vs Fail Closed")
    print("2. Sensitive Error Disclosure")
    print("3. Interrupted Payment and Rollback")

    pause()

    # DEMO 1

    fail_open_demo()

    next_demo(2)

    # DEMO 2

    error_leak_demo()

    next_demo(3)

    # DEMO 3

    payment_demo()

    heading("ALL DEMONSTRATIONS COMPLETED")

    print("Demo 1: Authentication security")
    print("Demo 2: Secure error handling")
    print("Demo 3: Transaction atomicity")

    print("\nReview a10_demo.log for diagnostic events.")

    print("\nKEY LESSONS:")

    print("1. Fail closed when verification fails.")
    print("2. Never expose sensitive error details.")
    print("3. Roll back incomplete transactions.")

    print("\nThank you!")


# ==========================================
# MAIN FUNCTION
# ==========================================

def main():

    arg = (
        sys.argv[1].lower()
        if len(sys.argv) > 1
        else ""
    )

    actions = {
        "all": run_all,
        "demo": run_all,
        "1": fail_open_demo,
        "2": error_leak_demo,
        "3": payment_demo
    }

    if arg in actions:

        try:

            actions[arg]()

        except KeyboardInterrupt:

            print("\nDemonstration stopped.")

    else:

        print("Usage:")

        print("python3 demo.py all")
        print("python3 demo.py 1")
        print("python3 demo.py 2")
        print("python3 demo.py 3")


if __name__ == "__main__":
    main()
