import unittest
from detector import detect

def fail(s, ip, user="root"):
    return f"Dec 27 10:00:{s:02d} host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"

class T(unittest.TestCase):
    def test_bruteforce(self):
        a = detect([fail(i, "203.0.113.9") for i in range(5)])
        self.assertEqual(a[0]["type"], "brute_force")

    def test_slow_attempts_not_flagged(self):
        lines = [f"Dec 27 10:{m:02d}:00 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2" for m in range(5)]
        self.assertEqual(detect(lines), [])

    def test_login_after_attack(self):
        lines = [fail(i, "203.0.113.9") for i in range(5)]
        lines.append("Dec 27 10:00:30 host sshd[1]: Accepted password for root from 203.0.113.9 port 22 ssh2")
        self.assertTrue(detect(lines)[0]["login_after_attack"])

    def test_user_spraying(self):
        lines = [fail(i, "203.0.113.7", u) for i, u in enumerate(["a", "b", "c"])]
        self.assertEqual(detect(lines)[0]["type"], "user_spraying")

if __name__ == "__main__":
    unittest.main()
