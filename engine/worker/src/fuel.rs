// SPDX-License-Identifier: Apache-2.0
use crate::{Session, threads::Lock};
use alloc::{collections::BTreeMap, sync::Arc};
use wasmtime::{Caller, Engine, Result, Store, Trap};

#[derive(Clone, Copy)]
enum Phase {
    Running,
    Preparing(u32),
    Exiting,
}

impl Phase {
    fn blocks(self, id: u32) -> bool {
        match self {
            Self::Running => false,
            Self::Preparing(owner) => owner != id,
            Self::Exiting => true,
        }
    }
}

enum Balance {
    Running,
    Host(u64),
    Finished(u64),
}

pub(crate) struct Accounts {
    phase: Phase,
    balances: BTreeMap<u32, Balance>,
    pub(crate) control: Option<u64>,
}

impl Accounts {
    pub(crate) fn accepts_threads(&self) -> bool {
        matches!(self.phase, Phase::Running)
    }

    pub(crate) fn reserve(&mut self, id: u32, fuel: u64) {
        assert!(self.balances.insert(id, Balance::Host(fuel)).is_none());
    }

    pub(crate) fn remove(&mut self, id: u32) {
        assert!(self.balances.remove(&id).is_some());
    }

    pub(crate) fn reclaim(&mut self, id: u32) -> u64 {
        match self.balances.get_mut(&id) {
            Some(Balance::Finished(fuel)) => core::mem::take(fuel),
            _ => 0,
        }
    }
}

pub(crate) struct Fuel {
    accounts: Lock<Accounts>,
}

impl Fuel {
    pub(crate) fn new(fuel: u64, control: Option<u64>) -> Arc<Self> {
        let mut accounts = Accounts {
            phase: Phase::Running,
            balances: BTreeMap::new(),
            control,
        };
        accounts.reserve(1, fuel - control.unwrap_or(0));
        Arc::new(Self {
            accounts: Lock::new(accounts),
        })
    }

    pub(crate) fn stopping(&self, id: u32) -> bool {
        self.accounts.lock().phase.blocks(id)
    }

    pub(crate) fn install(self: &Arc<Self>, store: &mut Store<Session>) {
        let fuel = self.clone();
        store.call_hook(move |store, hook| {
            let mut accounts = fuel.accounts.lock();
            let id = store.data().thread_id;
            if hook.entering_host() {
                // Engine libcalls, including epoch checks, can keep fuel in a
                // machine register. Only an explicit WANI import or successful
                // guest return can publish a refundable Store balance.
                *accounts.balances.get_mut(&id).unwrap() = Balance::Host(0);
            } else if !accounts.phase.blocks(id) {
                *accounts.balances.get_mut(&id).unwrap() = Balance::Running;
            }
            if hook.exiting_host() && accounts.phase.blocks(id) {
                return Err(Trap::Interrupt.into());
            }
            Ok(())
        });
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|_| Err(Trap::Interrupt.into()));
    }

    pub(crate) fn publish(caller: &Caller<'_, Session>) -> Result<()> {
        let fuel = caller.data().fuel.as_ref().unwrap();
        let mut accounts = fuel.accounts.lock();
        *accounts.balances.get_mut(&caller.data().thread_id).unwrap() =
            Balance::Host(caller.get_fuel()?);
        if accounts.phase.blocks(caller.data().thread_id) {
            return Err(Trap::Interrupt.into());
        }
        Ok(())
    }

    // The account lock makes a transfer and the caller's published balance atomic.
    pub(crate) fn transfer<T>(
        &self,
        caller: &mut Caller<'_, Session>,
        action: impl FnOnce(&mut Accounts, &mut Caller<'_, Session>) -> Result<T>,
    ) -> Result<T> {
        let mut accounts = self.accounts.lock();
        if accounts.phase.blocks(caller.data().thread_id) {
            return Err(Trap::Interrupt.into());
        }
        let result = action(&mut accounts, caller);
        *accounts.balances.get_mut(&caller.data().thread_id).unwrap() =
            Balance::Host(caller.get_fuel()?);
        result
    }

    pub(crate) fn complete(&self, id: u32, fuel: u64) {
        *self.accounts.lock().balances.get_mut(&id).unwrap() = Balance::Finished(fuel);
    }

    pub(crate) fn reclaim(&self, id: u32) -> u64 {
        self.accounts.lock().reclaim(id)
    }

    pub(crate) fn prepare_exit(&self, engine: &Engine, id: u32, fuel: u64) {
        {
            let mut accounts = self.accounts.lock();
            if accounts.phase.blocks(id) {
                drop(accounts);
                crate::threads::await_process_exit();
            }
            accounts.phase = Phase::Preparing(id);
            *accounts.balances.get_mut(&id).unwrap() = Balance::Host(fuel);
        }
        // Only the exit owner can resume guest code. Other Stores publish or
        // lose their register balances at the epoch boundary before cleanup.
        engine.increment_epoch();
        loop {
            let accounts = self.accounts.lock();
            if !accounts
                .balances
                .iter()
                .any(|(thread, balance)| *thread != id && matches!(balance, Balance::Running))
            {
                return;
            }
            drop(accounts);
            crate::threads::wait_for_fuel_publication();
        }
    }

    pub(crate) fn exit(&self, engine: &Engine, id: u32, fuel: u64) -> u64 {
        self.prepare_exit(engine, id, fuel);
        let mut accounts = self.accounts.lock();
        accounts.phase = Phase::Exiting;
        accounts.control.unwrap_or(0)
            + accounts
                .balances
                .values()
                .map(|balance| match balance {
                    Balance::Host(fuel) | Balance::Finished(fuel) => *fuel,
                    Balance::Running => unreachable!(),
                })
                .sum::<u64>()
    }
}
