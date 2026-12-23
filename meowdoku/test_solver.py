import unittest

from solver import parse_board, solve


class SolverTests(unittest.TestCase):
    def test_unique_solution(self):
        board = parse_board("ABBB\nABBB\nACCC\nDDDD")
        self.assertEqual(solve(board), [[2, 0, 3, 1]])

    def test_multiple_solutions(self):
        board = parse_board("AAAA\nBBBB\nCCCC\nDDDD")
        solutions = solve(board)
        self.assertEqual(
            {tuple(solution) for solution in solutions},
            {(1, 3, 0, 2), (2, 0, 3, 1)},
        )

    def test_diagonal_touching_is_unsatisfiable(self):
        self.assertEqual(solve(parse_board("AA\nBB")), [])

    def test_single_cell(self):
        self.assertEqual(solve(parse_board("A")), [[0]])

    def test_space_separated_labels(self):
        board = parse_board("red blue blue blue\nred blue blue blue\nred green green green\nyellow yellow yellow yellow")
        self.assertEqual(solve(board), [[2, 0, 3, 1]])

    def test_invalid_boards(self):
        for text in ("", "AAA\nBB", "AA\nAA", "AB\nBA"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_board(text)

    def test_invalid_limit(self):
        with self.assertRaises(ValueError):
            solve(parse_board("A"), limit=0)


if __name__ == "__main__":
    unittest.main()