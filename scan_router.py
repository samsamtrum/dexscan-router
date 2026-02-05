#!/usr/bin/env python3
"""Continuously scan for real, trustworthy DEX routers on Base."""
import argparse
import json
import os
import time
from dataclasses import dataclass
from typing import Optional

try:
    import yaml
except ImportError:  # pragma: no cover - runtime dependency
    yaml = None

try:
    from web3 import Web3
except ImportError as exc:  # pragma: no cover - runtime dependency
    raise SystemExit("web3 is required. Install with: pip install web3") from exc

CONFIG_PATH = "config.yaml"
ROUTER_FILE = "routeraddress.txt"
STATE_FILE = "last_scanned_block.json"

PAIR_CREATED_TOPIC = Web3.keccak(text="PairCreated(address,address,address,uint256)").hex()
POOL_CREATED_TOPIC = Web3.keccak(text="PoolCreated(address,address,uint24,int24,address)").hex()

SWAP_SELECTORS = {
    "0x38ed1739",  # swapExactTokensForTokens
    "0x7ff36ab5",  # swapExactETHForTokens
    "0x18cbafe5",  # swapExactTokensForETH
    "0x04e45aaf",  # exactInput
    "0x5023b4df",  # exactOutput
}

EIP1967_IMPLEMENTATION_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
)


@dataclass(frozen=True)
class ScanConfig:
    rpcs: list[str]
    factories: list[str]
    start_block: int
    poll_delay: float
    batch_size: int


def load_config(path: str) -> ScanConfig:
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Missing {path}. Create config.yaml with rpc list as shown in the prompt."
        )
    if yaml is None:
        raise SystemExit("pyyaml is required. Install with: pip install pyyaml")
    with open(path, "r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    rpcs = raw.get("rpc", [])
    factories = raw.get("factories", [])
    return ScanConfig(
        rpcs=[str(item).strip() for item in rpcs if str(item).strip()],
        factories=[Web3.to_checksum_address(addr) for addr in factories],
        start_block=int(raw.get("start_block", 0)),
        poll_delay=float(raw.get("poll_delay", 6.0)),
        batch_size=int(raw.get("batch_size", 2000)),
    )


class RpcPool:
    def __init__(self, urls: list[str]):
        if not urls:
            raise ValueError("RPC list is empty. Update config.yaml")
        self.urls = urls
        self.index = 0

    def _provider(self, url: str) -> Web3:
        if url.startswith("ws"):
            return Web3(Web3.WebsocketProvider(url))
        return Web3(Web3.HTTPProvider(url))

    def web3(self) -> Web3:
        url = self.urls[self.index % len(self.urls)]
        self.index = (self.index + 1) % len(self.urls)
        return self._provider(url)

    def call(self, func, *args, **kwargs):
        delay = 1.0
        for _ in range(len(self.urls) * 3):
            w3 = self.web3()
            try:
                return func(w3, *args, **kwargs)
            except Exception:
                time.sleep(delay)
                delay = min(delay * 2, 10)
        raise RuntimeError("All RPCs failed")


class RouterScanner:
    def __init__(self, config: ScanConfig):
        self.config = config
        self.rpc_pool = RpcPool(config.rpcs)
        self.known_routers = self._load_existing()
        self.last_scanned_block = self._load_state()
        self.factory_set = set(config.factories)

    def _load_existing(self) -> set[str]:
        if not os.path.exists(ROUTER_FILE):
            return set()
        with open(ROUTER_FILE, "r", encoding="utf-8") as handle:
            return {line.strip() for line in handle if line.strip()}

    def _load_state(self) -> int:
        if not os.path.exists(STATE_FILE):
            return self.config.start_block
        with open(STATE_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return int(data.get("last_scanned_block", self.config.start_block))

    def _save_state(self, block_number: int) -> None:
        with open(STATE_FILE, "w", encoding="utf-8") as handle:
            json.dump({"last_scanned_block": block_number}, handle)

    def show_config(self) -> None:
        latest = self.rpc_pool.call(lambda w3: w3.eth.block_number)
        print("RPCs:")
        for url in self.config.rpcs:
            print(f"- {url}")
        print("Factories:")
        for address in self.config.factories:
            print(f"- {address}")
        print(f"Block current: {latest}")
        print(f"Last scanned block: {self.last_scanned_block}")

    def run(self) -> None:
        while True:
            try:
                self.scan_once()
            except Exception:
                time.sleep(self.config.poll_delay)

    def scan_once(self) -> None:
        latest = self.rpc_pool.call(lambda w3: w3.eth.block_number)
        start = min(self.last_scanned_block, latest)
        if start == 0:
            start = 1
        for batch_start in range(start, latest + 1, self.config.batch_size):
            batch_end = min(batch_start + self.config.batch_size - 1, latest)
            self.scan_factory_events(batch_start, batch_end)
            self.scan_blocks(batch_start, batch_end)
            self.last_scanned_block = batch_end + 1
            self._save_state(self.last_scanned_block)
        time.sleep(self.config.poll_delay)

    def scan_factory_events(self, start: int, end: int) -> None:
        topics = [[PAIR_CREATED_TOPIC, POOL_CREATED_TOPIC]]
        for factory in self.config.factories:
            self.rpc_pool.call(
                lambda w3: w3.eth.get_logs(
                    {
                        "fromBlock": start,
                        "toBlock": end,
                        "address": factory,
                        "topics": topics,
                    }
                )
            )

    def scan_blocks(self, start: int, end: int) -> None:
        for block_number in range(start, end + 1):
            block = self.rpc_pool.call(
                lambda w3: w3.eth.get_block(block_number, full_transactions=True)
            )
            for tx in block.transactions:
                if tx.to is None:
                    self.check_new_contract(tx)
                else:
                    self.check_router_activity(tx)

    def check_new_contract(self, tx) -> None:
        receipt = self.rpc_pool.call(lambda w3: w3.eth.get_transaction_receipt(tx.hash))
        contract_address = receipt.contractAddress
        if not contract_address:
            return
        self.evaluate_router(Web3.to_checksum_address(contract_address))

    def check_router_activity(self, tx) -> None:
        if not tx.input or len(tx.input) < 10:
            return
        selector = tx.input[:10]
        if selector not in SWAP_SELECTORS:
            return
        self.evaluate_router(Web3.to_checksum_address(tx.to))

    def evaluate_router(self, address: str) -> None:
        if not self.is_new_router(address):
            return
        code = self.rpc_pool.call(lambda w3: w3.eth.get_code(address))
        if not code or code == b"\x00":
            return
        if len(code) < 150:
            return
        implementation = self.resolve_proxy(address, code)
        target = implementation or address
        if not self.has_swap_selector(target):
            return
        factory = self.get_factory(target)
        if not factory or factory not in self.factory_set:
            return
        if not self.has_activity(address):
            return
        self.record_router(address)

    def resolve_proxy(self, address: str, code: bytes) -> Optional[str]:
        code_hex = code.hex()
        if code_hex.startswith("363d3d373d3d3d363d73"):
            impl = self.read_eip1967(address)
            return impl
        impl = self.read_eip1967(address)
        return impl

    def read_eip1967(self, address: str) -> Optional[str]:
        try:
            raw = self.rpc_pool.call(
                lambda w3: w3.eth.get_storage_at(address, EIP1967_IMPLEMENTATION_SLOT)
            )
        except Exception:
            return None
        if not raw or raw == b"\x00" * 32:
            return None
        impl_address = Web3.to_checksum_address(raw[-20:].hex())
        return impl_address

    def has_swap_selector(self, address: str) -> bool:
        code = self.rpc_pool.call(lambda w3: w3.eth.get_code(address))
        if not code:
            return False
        code_hex = code.hex()
        return any(selector[2:] in code_hex for selector in SWAP_SELECTORS)

    def get_factory(self, address: str) -> Optional[str]:
        data = "0xc45a0155"  # factory()
        try:
            result = self.rpc_pool.call(
                lambda w3: w3.eth.call({"to": address, "data": data})
            )
        except Exception:
            return None
        if not result or result == b"\x00" * 32:
            return None
        return Web3.to_checksum_address(result[-20:].hex())

    def has_activity(self, address: str) -> bool:
        latest = self.rpc_pool.call(lambda w3: w3.eth.block_number)
        start = max(latest - 5000, 1)
        for block_number in range(start, latest + 1):
            block = self.rpc_pool.call(
                lambda w3: w3.eth.get_block(block_number, full_transactions=True)
            )
            for tx in block.transactions:
                if tx.to and Web3.to_checksum_address(tx.to) == address:
                    if tx.input and tx.input[:10] in SWAP_SELECTORS:
                        return True
        return False

    def is_new_router(self, address: str) -> bool:
        if address in self.known_routers:
            return False
        if os.path.exists(ROUTER_FILE):
            with open(ROUTER_FILE, "r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip() == address:
                        self.known_routers.add(address)
                        return False
        return True

    def record_router(self, address: str) -> None:
        with open(ROUTER_FILE, "a", encoding="utf-8") as handle:
            handle.write(f"{address}\n")
        self.known_routers.add(address)
        print(f"[FOUND] {address}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--show-config", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config = load_config(CONFIG_PATH)
    scanner = RouterScanner(config)
    if args.show_config:
        scanner.show_config()
        return
    scanner.run()


if __name__ == "__main__":
    main()
