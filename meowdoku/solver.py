"""Solve cat-placement puzzles from a text grid of region labels."""

import argparse
from pathlib import Path

from z3 import Abs, Distinct, If, Int, Or, Solver, Sum, sat, unsat


def parse_board(text: str) -> list[list[str]]:
    board = [
        line.split() if len(line.split()) > 1 else list(line.strip())
        for line in text.splitlines()
        if line.strip()
    ]
    size = len(board)
    if not size or any(len(row) != size for row in board):
        raise ValueError("Board must be a nonempty square grid.")
    regions = {label for row in board for label in row}
    if len(regions) != size:
        raise ValueError(f"Expected {size} regions; found {len(regions)}.")
    # Validate edge-connected regions in Python, not as Z3 constraints.
    for label in regions:
        cells = {
            (row, column)
            for row in range(size)
            for column in range(size)
            if board[row][column] == label
        }
        pending = [cells.pop()]
        while pending:
            row, column = pending.pop()
            for neighbor in (
                (row - 1, column), (row + 1, column),
                (row, column - 1), (row, column + 1),
            ):
                if neighbor in cells:
                    cells.remove(neighbor)
                    pending.append(neighbor)
        if cells:
            raise ValueError(f"Region {label!r} must be connected along edges.")
    return board


def solve(board: list[list[str]], limit: int = 2) -> list[list[int]]:
    if limit < 1:
        raise ValueError("Solution limit must be positive.")
    size = len(board)

    # Exactly one cat per row: each integer selects that row's cat column.
    # Indices start at zero: cat_columns[2] == 6 means row 3, column 7.
    cat_columns = [Int(f"cat_column_{row}") for row in range(size)]
    solver = Solver()
    # Every selected column must be inside the board.
    for column in cat_columns:
        solver.add(column >= 0, column < size)

    # Exactly one cat per column: N cats choose N valid columns without repeats.
    solver.add(Distinct(cat_columns))

    # No diagonal touching: cats in consecutive rows cannot be one column apart.
    # Distinct already prevents vertical touching; one cat per row prevents
    # horizontal touching. Cats more than one row apart cannot touch.
    for row in range(size - 1):
        solver.add(Abs(cat_columns[row] - cat_columns[row + 1]) != 1)

    # Exactly one cat per region: each matching cell contributes 1 when its
    # row's cat selects that column, otherwise 0. Require their sum to be 1.
    for label in {label for row in board for label in row}:
        solver.add(Sum([
            If(cat_columns[row] == column, 1, 0)
            for row in range(size)
            for column in range(size)
            if board[row][column] == label
        ]) == 1)

    solutions = []
    while len(solutions) < limit:
        result = solver.check()
        if result == unsat:
            break
        if result != sat:
            raise RuntimeError(f"Z3 returned unknown: {solver.reason_unknown()}")
        model = solver.model()
        solution = [model.eval(column).as_long() for column in cat_columns]
        solutions.append(solution)
        # Exclude this solution by requiring at least one cat to move.
        # If the next check is unsat, no other solution exists. The default
        # limit of 2 lets us distinguish unique from multiple solutions.
        solver.add(Or([
            column != value for column, value in zip(cat_columns, solution)
        ]))
    return solutions


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("board", type=Path, help="Text grid of region labels")
    args = parser.parse_args()
    try:
        board = parse_board(args.board.read_text(encoding="utf-8"))
        solutions = solve(board)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(2, f"Error: {error}\n")
    if not solutions:
        print("No solution.")
        return
    print("Unique solution." if len(solutions) == 1 else "Multiple solutions; showing one.")
    width = max(len(label) for row in board for label in row) + 1
    for row, labels in enumerate(board):
        print(" ".join(
            (label + ("*" if solutions[0][row] == column else ".")).ljust(width)
            for column, label in enumerate(labels)
        ))
    print("Cats (row, column), counting from 1:")
    print(" ".join(
        f"({row + 1}, {column + 1})"
        for row, column in enumerate(solutions[0])
    ))


if __name__ == "__main__":
    main()