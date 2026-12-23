# Meowdoku Solver
Solves Meowdoku cat-placement puzzles with the [Z3](https://github.com/Z3Prover/z3)
SMT solver.

Rules for an N×N board split into N regions (by color):

* One cat per row, column, and region.
* Cats cannot touch, including diagonally.

## Setup

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

```sh
.venv/bin/python solver.py examples/lvl62.txt
```

```
Unique solution.
A. A. A. A. A. A. B*
A* A. A. A. A. C. B.
A. A. A. A. D. C* B.
A. A. A. E* D. C. B.
A. F* G. E. D. C. B.
A. F. G. E. D* C. B.
F. F. G* E. D. C. B.
Cats (row, column), counting from 1:
(1, 7) (2, 1) (3, 6) (4, 4) (5, 2) (6, 5) (7, 3)
```

`*` marks a cat. The solver also reports whether the solution is unique or
whether there are multiple solutions.

## Board Format
A text file with one row per line. Each cell is a region label:

* Single-character labels with no separators: `AABB`
* Labels separated by spaces: `red red blue blue`

The board must be square, have exactly N distinct regions, and each region must
be connected. See [examples/](examples/).

## Tests

```sh
.venv/bin/python -m unittest test_solver
```
