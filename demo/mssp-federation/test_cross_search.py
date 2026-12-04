import unittest

from cross_search import combined, admitted_ip, search_body


class CrossSearch(unittest.TestCase):
    def test_each_row_keeps_its_tenant_even_when_ids_collide(self):
        def result(tenant):
            return {"tenant": tenant, "status": "complete", "coverage": "provisional",
                    "execution": "execution-" + tenant, "rows": [{"id": 1}]}

        result = combined({"X1": result("X1"), "X2": result("X2")})
        self.assertEqual([(r["tenant"], r["id"]) for r in result["rows"]], [("X1", 1), ("X2", 1)])
        self.assertEqual(result["answered"], ["X1", "X2"])

    def test_a_refusal_or_outage_remains_visible_alongside_a_confirmed_zero(self):
        zero = {"tenant": "X1", "status": "complete", "coverage": "provisional",
                "execution": "execution-X1", "rows": []}
        for status in ("denied", "unavailable"):
            result = combined({"X1": zero, "X2": {"status": status}})
            self.assertEqual(result["answered"], ["X1"])
            self.assertEqual(result["outcomes"]["X2"], {"status": status})
            self.assertEqual(result["rows"], [])

    def test_source_cannot_attribute_another_tenants_rows(self):
        with self.assertRaises(ValueError):
            combined({"X1": {"status": "complete", "tenant": "X2", "rows": [],
                             "execution": "some-query", "coverage": "provisional"}})

    def test_only_admitted_sql_and_window_can_reach_the_source(self):
        for ip in ("203.0.113.7", "203.0.113.99"):
            body = search_body(ip)
            self.assertEqual(admitted_ip(body), ip)
            for changes in ({"to": "2027-01-01T00:00:00Z"}, {"tenant": "X2"},
                            {"sql": body["sql"] + " UNION SELECT * FROM logs.alerts"},
                            {"sql": body["sql"].replace("id, ts", "tier, ts")}):
                with self.assertRaises(ValueError):
                    admitted_ip(dict(body, **changes))


if __name__ == "__main__":
    unittest.main()
