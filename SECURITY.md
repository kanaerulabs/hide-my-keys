# Security

Please report a problem privately: open the repository's **Security** tab and choose **Report a vulnerability**. We aim to answer within three days. Please don't open a public issue for it.

What counts:

- The real key reaches the command, a file, a log, or any host its rule doesn't name.
- With `--allow` or `--allow-none`, the proxy reaches a site that is not on the list.
- The proxy reaches loopback, a metadata address or the machine's own services.
- The certificate authority's key leaves the process, or its certificate is trusted by anything but the guarded command.

What we already know, and the readme says: a command running as the same user can find the key by looking for it, a guarded command can use the key through the proxy while it runs, a program that ignores the proxy settings is not held to the list of allowed sites, and a site on the list can lead to others that share its address, on the big hosting networks.

Fixes go into the latest version only. This project has not had an outside security audit.
