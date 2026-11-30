# Security Policy

## Supported Versions

We are following [*CalVer*](https://calver.org) with generous backwards-compatibility guarantees.
Therefore we only support the latest version.

That said, you shouldn't be afraid to upgrade if you're only using our documented public APIs and pay attention to `DeprecationWarning`s.
Whenever there is a need to break compatibility, it is announced [in the changelog](../CHANGELOG.md) and raises a `DeprecationWarning` for a year (if possible) before it's finally really broken.


## Reporting a Vulnerability

> [!CAUTION]
> *pem* is an offline tool for parsing trusted inputs.
> Do not bother opening security advisories for ReDoS or similar performance issues; they will be closed swiftly.

To report a security vulnerability, please use the [Tidelift security contact](https://tidelift.com/security).
Tidelift will coordinate the fix and disclosure.
