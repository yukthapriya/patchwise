import yaml


def parse(text):
    return yaml.load(text, Loader=yaml.FullLoader)


def defaults(text):
    return yaml.safe_load(text)
