import unittest

from project import greet

class TestGreet(unittest.TestCase):
    def test_default(self):
        self.assertEqual(greet(""), "Hello, world!")

    def test_name(self):
        self.assertEqual(greet("OlliE"), "Hello, OlliE!")

if __name__ == "__main__":
    unittest.main()
