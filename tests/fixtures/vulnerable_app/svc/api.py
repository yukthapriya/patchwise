from svc.loader import parse


def route(p):
    return lambda f: f


@route("/upload")
def upload(body):
    return helper(body)


def helper(body):
    return parse(body)
