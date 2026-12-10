# Copyright (c) 2026 msellouh
"""A tiny server module for the demo."""


def parse(body):
    return body.strip()


def handle_items(body):
    return store(parse(body))


def store(item):
    return item
