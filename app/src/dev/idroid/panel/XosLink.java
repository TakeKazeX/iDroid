// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.os.FileObserver;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

/** Serializes XOS ownership with Wi-Fi and privilege backend changes. */
final class XosLink implements ServiceConnection {
    static final String KEY = "airdrop_xos";
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private static final HostPrivilege.Listener listener = tier -> refresh();
    private static XosLink current;
    private final Context context;
    private final File snapshot;
    private FileObserver observer;
    private Shizuku.UserServiceArgs binding;
    private IBinder server;
    private XosPeers peers;
    private BluetoothLeAdvertiser advertiser;
    private final AdvertiseCallback callback = new AdvertiseCallback() {
        @Override public void onStartFailure(int errorCode) {
            Log.w("iDroid", "AirDrop advertising failed: " + errorCode);
        }
    };
    private HostPrivilege.Tier tier = HostPrivilege.Tier.NONE;

    private XosLink(Context app) {
        context = app;
        snapshot = new File(Kernel.home(app), "network-awdl");
        snapshot.delete();
    }

    static void start(Context app) {
        worker.execute(() -> {
            if (current == null) {
                current = new XosLink(app);
                HostPrivilege.addListener(listener);
            }
            current.update();
        });
    }

    static void refresh() {
        worker.execute(() -> {
            if (current != null) current.update();
        });
    }

    @SuppressWarnings("deprecation")
    private void observeBrowser() {
        observer = new FileObserver(snapshot.getPath(), FileObserver.ATTRIB) {
            @Override public void onEvent(int event, String path) {
                worker.execute(() -> {
                    if (current == XosLink.this && observer == this) advertise();
                });
            }
        };
        observer.startWatching();
    }

    // A short AirDrop discovery request, for the guest's share sheet. Apple manufacturer
    // data type 5, 18-byte body, no contact hashes or device identifiers.
    private void advertise() {
        stopAdvertising();
        peers.search();
        BluetoothAdapter adapter = BluetoothLink.adapter(context);
        try {
            if (adapter != null && context.checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
                    == PackageManager.PERMISSION_GRANTED) advertiser = adapter.getBluetoothLeAdvertiser();
            if (advertiser != null) {
                byte[] payload = new byte[20];
                payload[0] = 5;
                payload[1] = 18;
                AdvertiseData data = new AdvertiseData.Builder().addManufacturerData(0x004c, payload).build();
                AdvertiseSettings settings = new AdvertiseSettings.Builder().setConnectable(false)
                        .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                        .setTimeout(30000).build();
                advertiser.startAdvertising(settings, data, callback);
                return;
            }
        } catch (SecurityException | IllegalStateException e) {
            Log.w("iDroid", "Starting AirDrop discovery", e);
        }
        Log.w("iDroid", "AirDrop discovery needs Bluetooth and its permission");
    }

    private void stopAdvertising() {
        if (advertiser == null) return;
        try {
            advertiser.stopAdvertising(callback);
        } catch (SecurityException | IllegalStateException e) {
            Log.w("iDroid", "Stopping AirDrop discovery", e);
        }
        advertiser = null;
    }

    static void stop() {
        worker.execute(() -> {
            HostPrivilege.removeListener(listener);
            if (current != null) current.release();
            current = null;
        });
    }

    private void update() {
        boolean enabled = context.getSharedPreferences("panel", Context.MODE_PRIVATE)
                .getBoolean(KEY, false);
        HostPrivilege.Tier next = enabled ? HostPrivilege.activeTier() : HostPrivilege.Tier.NONE;
        if (next == tier) return;
        release();
        tier = next;
        if (tier == HostPrivilege.Tier.DIRECT_ROOT) {
            acquire(HostPrivilege.rootServer());
        } else if (tier == HostPrivilege.Tier.SHIZUKU_ROOT) {
            // Wrapping a service obtained by the app cannot work here. The
            // ServiceManager lookup itself requires the privileged SELinux domain.
            binding = new Shizuku.UserServiceArgs(new ComponentName(context, PrivilegeRootServer.class))
                    .daemon(false).processNameSuffix("xos");
            try {
                Shizuku.bindUserService(binding, this);
            } catch (RuntimeException e) {
                binding = null;
                Log.e("iDroid", "Binding XOS UserService", e);
            }
        }
    }

    @Override public void onServiceConnected(ComponentName name, IBinder service) {
        worker.execute(() -> {
            if (binding != null && current == this) acquire(service);
        });
    }

    @Override public void onServiceDisconnected(ComponentName name) {
        worker.execute(() -> {
            if (current == this && binding != null) release();
        });
    }

    private String mac = "";

    private int request(boolean enable) throws RemoteException {
        Parcel data = Parcel.obtain(), reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(PrivilegeRootServer.DESCRIPTOR);
            data.writeInt(enable ? 1 : 0);
            if (!server.transact(PrivilegeRootServer.CODE_XOS, data, reply, 0))
                throw new RemoteException("XOS transaction unavailable");
            reply.readException();
            int index = reply.readInt();
            mac = reply.readString();
            return index;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private void acquire(IBinder service) {
        if (service == null || service == server) return;
        server = service;
        try {
            int index = request(true);
            if (index == 0) {
                release();
                return;
            }
            NetworkInterface net = NetworkInterface.getByIndex(index);
            if (net == null || !"xos0".equals(net.getName())) throw new IOException("xos0 lost");
            File tmp = new File(snapshot.getPath() + ".tmp");
            String line = index + " " + net.getMTU()
                    + (mac != null && !mac.isEmpty() ? " " + mac : "") + "\n";
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(line.getBytes(StandardCharsets.US_ASCII));
            }
            if (!tmp.renameTo(snapshot)) throw new IOException("Cannot publish awdl0");
            peers = new XosPeers(net, service);
            peers.start();
            observeBrowser();
            Log.i("iDroid", "awdl0 ready on xos0 via " + tier);
        } catch (IOException | RemoteException | RuntimeException e) {
            Log.e("iDroid", "Starting AWDL", e);
            release();
        }
    }

    private void release() {
        if (observer != null) {
            observer.stopWatching();
            observer = null;
        }
        stopAdvertising();
        if (peers != null) peers.finish();
        peers = null;
        snapshot.delete();
        tier = HostPrivilege.Tier.NONE;
        if (server != null) {
            try {
                if (server.isBinderAlive()) request(false);
            } catch (RemoteException | RuntimeException e) {
                Log.w("iDroid", "Stopping AWDL", e);
            }
            server = null;
        }
        if (binding != null) {
            try {
                Shizuku.unbindUserService(binding, this, true);
            } catch (RuntimeException e) {
                Log.w("iDroid", "Unbinding XOS UserService", e);
            }
            binding = null;
        }
    }
}
