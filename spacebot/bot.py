#!/usr/bin/env python
# -*- coding: utf-8 -*-

import time
from socket import gethostname
from itertools import zip_longest
import signal
import argparse
from urllib.parse import urlparse, unquote

from circuits import handler, Component, BaseComponent, Debugger, Event, Timer, sleep

# from circuits.io import stdin

from circuits.net.events import connect, write
from circuits.net.sockets import TCPClient

from circuits.protocols.irc import IRC, USER, NICK, JOIN, QUIT
from circuits.protocols.irc.utils import irc_color_to_ansi
from circuits.protocols.irc.numerics import RPL_WELCOME, ERR_USERONCHANNEL

from spacebot.cmds import Commander


class SpaceBotClient(Component):
    channel = 'ircclient'

    def init(self, host, port=None, secure=False, nick=None, ircchannels=None, channel=channel):
        self.host = host
        self.port = port or 6667
        self.hostname = gethostname()

        self.nick = nick
        self.ircchannels = ircchannels

        self.secure = secure
        self.tcp = TCPClient(secure=secure, channel=self.channel).register(self)
        self.irc = IRC(channel=self.channel).register(self)
        self.reconnect_timer = None
        self.connection_attempt = 0

        self.last_called = 0
        self.max_rate = 1
        self.privmsg_queue = []

    def ready(self, component):
        self.fire(connect(self.host, self.port))

    def connected(self, host, port):
        print('Connected to %s:%d' % (host, port))
        self.connection_attempt += 1
        attempt = self.connection_attempt
        Timer(30, Event.create('registration_timeout', attempt)).register(self)

        nick = self.nick
        hostname = 'wc3.wechall.net:61221'
        # hostname = gethostname()
        name = '%s!spacebot (%s)' % (nick, hostname)

        self.fire(NICK(nick))
        self.fire(USER(nick, nick, hostname, name))

    def disconnected(self):
        print('Disconnected from %s:%d' % (self.host, self.port))
        self._schedule_reconnect()

    def unreachable(self, host, port, error=None):
        print('Unable to connect to %s:%d' % (host, port))
        self._schedule_reconnect()

    def error(self, source, message=None):
        # IRC ERROR messages are emitted after the server closes the link.
        if isinstance(message, str):
            print('IRC error from %s: %s' % (self.host, message))
            self._schedule_reconnect()

    def _schedule_reconnect(self):
        if self.reconnect_timer is None:
            print('Reconnecting to %s:%d in 10 seconds' % (self.host, self.port))
            self.reconnect_timer = Timer(10, Event.create('reconnect')).register(self)

    def registration_timeout(self, attempt):
        if attempt == self.connection_attempt and self.reconnect_timer is None:
            print('IRC registration timed out for %s:%d' % (self.host, self.port))
            self._schedule_reconnect()

    @handler('reconnect')
    def reconnect(self):
        self.reconnect_timer = None
        self.tcp.unregister()
        self.tcp = TCPClient(secure=self.secure, channel=self.channel).register(self)

    def numeric(self, source, numeric, *args):
        if numeric == RPL_WELCOME:
            self.connection_attempt += 1
            for channel, key in zip_longest(*self.ircchannels):
                self.fire(JOIN(channel, key))
        elif numeric == ERR_USERONCHANNEL:
            self.nick = newnick = '%s_' % self.nick
            self.fire(NICK(newnick))

    def join(self, source, channel):
        if source[0].lower() == self.nick.lower():
            print('Joined %s' % channel)
        else:
            print('--> %s (%s) has joined %s' % (source[0], '@'.join(source[1:]), channel))

    def notice(self, source, target, message):
        print('<%s> -> <%s> Notice - %s' % (source[0], target, irc_color_to_ansi(message)))

    @handler('privmsg', priority=1.0)
    def privmsg(self, event, source, target, message):
        print('<%s> -> <%s> %s' % (source[0], target, irc_color_to_ansi(message)))

        if source[0] == self.nick:
            event.stop()  # prevent recursion
            return

    @handler('request', priority=1.0)
    def request(self, event, message):
        event.stop()
        if message.command == 'PRIVMSG':
            if not self.privmsg_queue:
                self.fire(Event.create('privmsg_queue'))
            self.privmsg_queue.append(message)
            return
        self.last_called = time.time()
        message.encoding = self.irc.encoding
        self.fire(write(bytes(message)))

    @handler('privmsg_queue')
    def _privmsg_queue(self):
        while self.privmsg_queue:
            message = self.privmsg_queue.pop(0)
            message.encoding = self.irc.encoding
            self.last_called = time.time()
            self.fire(write(bytes(message)))
            elapsed = time.time() - self.last_called
            must_wait = 1 / self.max_rate - elapsed
            if must_wait > 0:
                yield sleep(max(0, must_wait))

    @handler('read', channel='stdin')
    def stdin_read(self, data):
        data = data.strip().decode('utf-8')

        print('<{:s}> {:s}'.format(self.nick, data))


class SpaceBot(BaseComponent):
    channel = 'ircconnections'

    @classmethod
    def main(cls, args=None):
        try:
            import setproctitle

            setproctitle.setproctitle('spaceonebot')
        except ImportError:
            pass
        parser = argparse.ArgumentParser(prog='spaceonebot')

        parser.add_argument('-s', '--server', action='append', help='URI of a server, e.g. ircs://spacebot@irc.libera.chat:6697/#channel')
        parser.add_argument('--without-stdin', action='store_true', help='Disable stdin commands')
        parser.add_argument('--without-readline', action='store_false', default=False, help='Disable readline prompt and tab completion')
        parser.add_argument('-d', '--debug', action='store_true', default=False, help='Enable debug verbose logging')

        args = parser.parse_args(args)
        conn = cls(args)
        if args.debug:
            Debugger().register(conn)
        conn.run()
        # if args.without_readline:
        #     stdin.register(client)
        # readline.parse_and_bind("tab: complete")
        # client.start()
        # time.sleep(0.3)
        # while client.running:
        #     client.stdin_read(raw_input('>>> '))
        return conn

    def __init__(self, args):
        super().__init__()
        self.servers = {}
        for server in args.server:
            self.add_server(server)
        self.commander = Commander(self, channel=self.channel).register(self)

    def add_server(self, server):
        server = urlparse(server)
        print('Adding server: %r' % (server,))
        ircchannels = []
        if server.fragment:
            channels, _, keys = ('#' + unquote(server.fragment)).partition(' ')
            ircchannels = [channels.split(','), keys.split(',')]
        client = SpaceBotClient(server.hostname, server.port, server.scheme == 'ircs', nick=server.username, ircchannels=ircchannels, channel=server.hostname).register(self)
        self.servers[client.channel] = client
        return client

    def remove_server(self, server, message='Leaving!'):
        for client in self.servers.values():
            if client.channel == server:
                client.fire(QUIT(message))
                return client

    def disconnect(self, message='Leaving!'):
        for server in self.servers:
            self.remove_server(server, message)

    @handler('unregistered', channel='*')
    def unregistered(self, child, parent):
        if parent is self and child in self.servers.values():
            self.servers.pop(child.channel)
        if not self.servers:
            self.stop()

    @handler('signal')
    def signal(self, event, signo, stack):
        if signo == signal.SIGINT:
            for client in self.servers.values():
                client.fire(QUIT('Keyboard interrupt'))
