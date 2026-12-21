"""shell/machine/ -- what the fake box IS: one description, answered the same by every command.

    hardware.py   CPU, memory, disks, kernel
    gpu.py        the GPUs, as nvidia-smi prints them
    network.py    interfaces, addresses, sockets (ifconfig, ip, netstat, ss)
    netsim.py     ping, traceroute and nmap against that network
    packages.py   dpkg / apt package lists from the image
    software.py   what is installed and at which version
"""
