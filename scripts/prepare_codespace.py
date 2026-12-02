"""Create a Codespace's private development keys (run by scripts/setup_devcontainer.sh).

The keys file itself is written by scripts.environment.prepare, which the workers and python run.py share; this
development entry point is never part of a service image.
"""

from scripts.environment import prepare

__all__ = ["prepare"]

if __name__ == "__main__":
    prepare()
