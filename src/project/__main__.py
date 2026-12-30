from . import greet

def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(prog="project")
    parser.add_argument("name", nargs="?", default="world")
    args = parser.parse_args()
    print(greet(args.name))

if __name__ == "__main__":
    main()
