import textwrap
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def own_git_settings(tmp_path_factory, monkeypatch):
    """Tests make throwaway git repos, so the user's own git settings must not apply. On a laptop
    that signs every commit, signing can't prompt from inside a test, and each commit failed."""
    empty = tmp_path_factory.getbasetemp() / "gitconfig"
    empty.touch()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "RepoPilot tests")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "tests@example.com")


def write(root: Path, files: dict):
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")
    return root


SHOP = {
    "shop/cart.py": '''
        """Shopping cart."""
        from shop.pricing import apply_discount

        TAX_RATE = 0.18


        class Cart:
            """A customer's cart of items."""

            def __init__(self):
                self.items = []

            def add_item(self, name, price, qty=1):
                """Add an item with a price and quantity to the cart."""
                self.items.append((name, price, qty))

            def remove_item(self, name):
                """Delete every item with this name from the cart."""
                self.items = [i for i in self.items if i[0] != name]

            def total(self, coupon=None):
                """Compute the total price including tax and an optional coupon."""
                subtotal = sum(p * q for _, p, q in self.items)
                if coupon:
                    subtotal = apply_discount(subtotal, coupon)
                return round(subtotal * (1 + TAX_RATE), 2)
    ''',
    "shop/pricing.py": '''
        """Discounts and coupons."""
        COUPONS = {"DIWALI10": 0.10, "WELCOME5": 0.05}


        def apply_discount(amount, coupon):
            """Reduce an amount by the percentage a coupon code gives."""
            return amount * (1 - COUPONS.get(coupon, 0))


        def parse_price(text):
            """Turn a string like 'Rs 1,299' into a number."""
            return float(text.replace("Rs", "").replace(",", "").strip())
    ''',
    "shop/users.py": '''
        """User accounts."""
        import hashlib


        def hash_password(password, salt):
            """Hash a password with a salt for storage."""
            return hashlib.sha256((salt + password).encode()).hexdigest()


        def getUserByEmail(users, email):
            """Find the user account that has this email address."""
            for u in users:
                if u["email"].lower() == email.lower():
                    return u
            return None
    ''',
    "README.md": '''
        # Shop
        A tiny shop used in tests. Carts, coupons and users.
    ''',
}


@pytest.fixture
def shop(tmp_path):
    return write(tmp_path / "shop_repo", SHOP)
