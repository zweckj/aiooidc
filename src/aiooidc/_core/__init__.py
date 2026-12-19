"""Protocol rules without I/O, shared by every role. Private: no stable API.

Functions here take plain data (bytes, dicts, an int status) and return values
or raise. Nothing here does HTTP, imports aiohttp or imports a role.
"""
