# SPDX-License-Identifier: Apache-2.0
"""Read the recipes needed for a team run's preflight without materializing them."""
import json
import os
from pathlib import Path

from aegis_core.primitives import real_path
from aegis_core.team_run_config import MAX_BYTES, TeamRunRefusal, parse_object, read_file

__all__ = ["HOME_PLACEHOLDER", "TeamRecipeRefusal", "recipe_file", "current_recipes", "recipe_needs", "recipe_path"]

HOME_PLACEHOLDER = "/REPLACE/WITH/your/home/folder"


class TeamRecipeRefusal(TeamRunRefusal):
    actions = {
        "recipes_invalid": "Correct the recipes file against the job recipes schema, then retry.",
        "recipe_missing": "Keep only recipes that the recipe template holds.",
        "recipe_placeholder": "Replace every placeholder in the kept part of the recipe template, then retry.",
    }


def _checked(value, place="recipes.json"):
    recipes = value.get("recipes") if isinstance(value, dict) else None
    if not isinstance(recipes, dict) or not isinstance(value.get("path", []), list):
        raise TeamRecipeRefusal("recipes_invalid", place) from None
    for name, recipe in recipes.items():
        if not (isinstance(name, str) and isinstance(recipe, dict) and isinstance(recipe.get("steps", []), list)):
            raise TeamRecipeRefusal("recipes_invalid", place) from None
    return value


def _fill(raw, place):
    try:
        home = str(Path.home())
        if len(home) > MAX_BYTES:
            raise TeamRecipeRefusal("recipes_invalid", place) from None
        home.encode("utf-8")
        replacement = json.dumps(home)[1:-1].encode("ascii")
    except (OSError, RuntimeError, UnicodeError):
        raise TeamRunRefusal("invalid_json", place) from None
    token = HOME_PLACEHOLDER.encode("ascii")
    if len(raw) + raw.count(token) * (len(replacement) - len(token)) > MAX_BYTES:
        raise TeamRunRefusal("invalid_json", place) from None
    return raw.replace(token, replacement)


def recipe_file(run):
    python = run.python
    place = "recipes.template"
    try:
        template = real_path(run.template)
    except (OSError, ValueError, RuntimeError):
        raise TeamRunRefusal("file_unreadable", place) from None
    raw = read_file(template, place)
    value = _checked(parse_object(_fill(raw, place), place), place)
    for index, name in enumerate(run.keep):
        if name not in value["recipes"]:
            raise TeamRecipeRefusal("recipe_missing", f"recipes.keep[{index}]") from None
    value["python"] = python
    value["identity"] = dict(run.document["recipes"]["commit_identity"])
    value["recipes"] = {name: value["recipes"][name] for name in run.keep}
    if "REPLACE" in json.dumps(value):
        raise TeamRecipeRefusal("recipe_placeholder", place) from None
    return value


def current_recipes(run):
    place = "recipes.json"
    try:
        raw = read_file(run.recipes, place)
    except TeamRunRefusal as error:
        if error.reason != "file_missing":
            raise
        return recipe_file(run)
    return _checked(parse_object(raw, place), place)


def recipe_needs(recipes):
    """First kept recipe by name for cargo and for cargo nextest, respectively."""
    cargo = nextest = None
    for name, recipe in sorted(_checked(recipes)["recipes"].items()):
        for step in recipe.get("steps", []):
            if not (isinstance(step, list) and step and isinstance(step[0], str) and Path(step[0]).name == "cargo"):
                continue
            cargo = cargo or name
            subcommand = next((word for word in step[1:] if isinstance(word, str) and not word.startswith(("-", "+"))),
                              None)
            if subcommand == "nextest":
                nextest = nextest or name
    return cargo, nextest


def recipe_path(recipes):
    return os.pathsep.join(item for item in _checked(recipes).get("path", []) if isinstance(item, str))
