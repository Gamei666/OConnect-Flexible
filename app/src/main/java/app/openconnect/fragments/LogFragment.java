/*
 * Adapted from OpenVPN for Android
 * Copyright (c) 2012-2013, Arne Schwabe
 * Copyright (c) 2013, Kevin Cernekee
 * All rights reserved.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library.
 */

package app.openconnect.fragments;

import android.app.Activity;
import android.app.ListFragment;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.preference.PreferenceManager;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.MimeTypeMap;
import android.widget.AdapterView;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import android.widget.AdapterView.OnItemLongClickListener;
import app.openconnect.R;
import app.openconnect.core.OpenConnectManagementThread;
import app.openconnect.core.OpenVpnService;
import app.openconnect.core.VPNConnector;
import app.openconnect.core.VPNLog;
import app.openconnect.core.VPNLog.LogArrayAdapter;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

public class LogFragment extends ListFragment {
	public static final String TAG = "OConnect";
	private static final int REQUEST_SAVE_LOG = 1;
	private static final String STATE_LOG_SNAPSHOT = "log_snapshot";
	private static final Executor LOG_WRITER = Executors.newSingleThreadExecutor();
	private File mLogSnapshot;

	private VPNConnector mConn;

	private CommonMenu mDropdown;
    private MenuItem mCancelButton;
    private boolean mDisconnected;

	private LogArrayAdapter mLogAdapter;
	private ListView mLogView;
	private Activity mActivity;

	private TextView mSpeedView;
	private View mSpeedDot;
	private View mStatusPanel;

    @Override
	public boolean onOptionsItemSelected(MenuItem item) {
		if (mConn == null || mConn.service == null) {
			return true;
		}
		if(item.getItemId()==R.id.clearlog) {
			mConn.service.clearLog();
			return true;
		} else if(item.getItemId()==R.id.sharelog) {
			shareLog();
			return true;
		} else if (item.getItemId() == R.id.savelog) {
			saveLog();
			return true;
		} else if(item.getItemId()==R.id.cancel) {
			if (mDisconnected) {
				mConn.service.startReconnectActivity(mActivity);
			} else {
				stopVPN();
			}
            return true;
		} else if(mDropdown.onOptionsItemSelected(item)) {
			return true;
		}
		return super.onOptionsItemSelected(item);

	}

    @Override
	public void onCreateOptionsMenu(Menu menu, MenuInflater inflater) {
		inflater.inflate(R.menu.logmenu, menu);
		mDropdown = new CommonMenu(getActivity(), menu, true);
		mCancelButton = menu.findItem(R.id.cancel);
		if (mConn != null) {
			updateUI(mConn.service);
		}
	}

	private synchronized void updateUI(OpenVpnService service) {
		if (service != null) {
			int state = service.getConnectionState();
			if (mCancelButton != null) {
				String title;
				if (state == OpenConnectManagementThread.STATE_DISCONNECTED) {
					title = getString(R.string.reconnect);
					mCancelButton.setIcon(R.drawable.ic_refresh_24);
					mCancelButton.setVisible(service.getReconnectName() != null);
					mDisconnected = true;
				} else {
					title = getString(R.string.disconnect);
					mCancelButton.setIcon(R.drawable.ic_close_24);
					mCancelButton.setVisible(true);
					mDisconnected = false;
				}
				mCancelButton.setTitle(title);
				mCancelButton.setTitleCondensed(title);
			}

			String byteCountSummary = "";
			if (state == OpenConnectManagementThread.STATE_CONNECTED) {
				byteCountSummary = " - " + mConn.getByteCountSummary();
			}
			mSpeedView.setText(getLogStatusText(service, state, byteCountSummary));
			mSpeedDot.setBackgroundResource(getLogStatusDot(service, state));

    		if (mLogAdapter == null) {
    			mLogAdapter = service.getArrayAdapter(mActivity);
    			mLogView.setAdapter(mLogAdapter);
    			mLogView.setSelection(mLogAdapter.getCount());
    		}
			boolean showStatus = state != OpenConnectManagementThread.STATE_DISCONNECTED ||
					mLogAdapter.getCount() > 0;
			mStatusPanel.setVisibility(showStatus ? View.VISIBLE : View.GONE);

    		SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getActivity());
    		mLogAdapter.setTimeFormat(prefs.getString("timestamp_format", VPNLog.DEFAULT_TIME_FORMAT));
		}
	}

	private String getLogStatusText(OpenVpnService service, int state, String byteCountSummary) {
		if (state == OpenConnectManagementThread.STATE_CONNECTED) {
			return getString(R.string.log_state_connected, byteCountSummary);
		}
		if (state == OpenConnectManagementThread.STATE_DISCONNECTED) {
			String profileName = service.getReconnectName();
			if (profileName != null) {
				return getString(R.string.log_state_reconnect, profileName);
			}
			return getString(R.string.log_state_disconnected);
		}
		String states[] = getResources().getStringArray(R.array.connection_states);
		return getString(R.string.log_state_progress, states[state]);
	}

	private int getLogStatusDot(OpenVpnService service, int state) {
		if (state == OpenConnectManagementThread.STATE_CONNECTED) {
			return R.drawable.bg_status_connected;
		}
		if (state == OpenConnectManagementThread.STATE_DISCONNECTED) {
			return service.getReconnectName() != null ?
					R.drawable.bg_status_warning : R.drawable.bg_status_idle;
		}
		return R.drawable.bg_status_warning;
	}

	@Override
	public void onResume() {
		super.onResume();

		mConn = new VPNConnector(mActivity, false) {
			@Override
			public void onUpdate(OpenVpnService service) {
				updateUI(service);
			}
		};
	}

	@Override
	public void onPause() {
		if (mConn.service != null) {
    		mConn.service.putArrayAdapter(mLogAdapter);
    		mLogAdapter = null;
		}
		mConn.unbind();
		super.onPause();
    }

	@Override
	public void onCreate(Bundle savedInstanceState) {
		super.onCreate(savedInstanceState);
		if (savedInstanceState != null) {
			String snapshot = savedInstanceState.getString(STATE_LOG_SNAPSHOT);
			if (snapshot != null) {
				mLogSnapshot = new File(getActivity().getCacheDir(), snapshot);
			}
		}
		setHasOptionsMenu(true);
	}

	@Override
	public void onSaveInstanceState(Bundle outState) {
		super.onSaveInstanceState(outState);
		if (mLogSnapshot != null) {
			outState.putString(STATE_LOG_SNAPSHOT, mLogSnapshot.getName());
		}
	}

    @Override
	public View onCreateView(LayoutInflater inflater, ViewGroup container,
			Bundle savedInstanceState) {
		View v = inflater.inflate(R.layout.logwindow, container, false);

		mActivity = getActivity();

		mLogView = (ListView)v.findViewById(android.R.id.list);
		mLogView.setOnItemLongClickListener(new OnItemLongClickListener() {

			@Override
			public boolean onItemLongClick(AdapterView<?> parent, View view,
					int position, long id) {
				ClipboardManager clipboard = (ClipboardManager)
						mActivity.getSystemService(Context.CLIPBOARD_SERVICE);
				ClipData clip = ClipData.newPlainText("Log Entry",((TextView) view).getText());
				clipboard.setPrimaryClip(clip);
				Toast.makeText(mActivity.getBaseContext(), R.string.copied_entry, Toast.LENGTH_SHORT).show();
				return true;
			}
		});

		mSpeedView = (TextView)v.findViewById(R.id.speed);
		mSpeedDot = v.findViewById(R.id.log_status_dot);
		mStatusPanel = v.findViewById(R.id.log_status_panel);
		return v;
    }

    private void stopVPN() {
    	if (mConn.service != null) {
    		Log.d(TAG, "connection terminated via UI");
    		mConn.service.stopVPN();
    	}
    }

	private void shareLog() {
		if (mConn == null || mConn.service == null) {
			return;
		}
		Intent intent = new Intent(Intent.ACTION_SEND);
		intent.setType("text/plain");
		intent.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.log_share_subject));
		intent.putExtra(Intent.EXTRA_TEXT, mConn.service.dumpLog());
		startActivity(Intent.createChooser(intent, getString(R.string.share_log)));
	}

	private void saveLog() {
		if (mLogSnapshot != null) {
			return;
		}
		try {
			mLogSnapshot = File.createTempFile("oconnect-log-", ".log", mActivity.getCacheDir());
			Files.write(mLogSnapshot.toPath(), mConn.service.dumpLog().getBytes(StandardCharsets.UTF_8));
			String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss", Locale.ROOT));
			String mimeType = MimeTypeMap.getSingleton().getMimeTypeFromExtension("log");
			Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT)
					.addCategory(Intent.CATEGORY_OPENABLE)
					.setType(mimeType == null ? "application/octet-stream" : mimeType)
					.putExtra(Intent.EXTRA_TITLE, "OConnect-Flexible-" + timestamp + ".log");
			startActivityForResult(intent, REQUEST_SAVE_LOG);
		} catch (IOException | ActivityNotFoundException | SecurityException error) {
			deleteSnapshot(mLogSnapshot);
			mLogSnapshot = null;
			Log.w(TAG, "Could not prepare log export", error);
			Toast.makeText(mActivity, R.string.save_log_failed, Toast.LENGTH_LONG).show();
		}
	}

	@Override
	public void onActivityResult(int requestCode, int resultCode, Intent data) {
		super.onActivityResult(requestCode, resultCode, data);
		if (requestCode != REQUEST_SAVE_LOG) {
			return;
		}
		File snapshot = mLogSnapshot;
		mLogSnapshot = null;
		if (resultCode != Activity.RESULT_OK) {
			deleteSnapshot(snapshot);
			return;
		}
		Context context = getActivity().getApplicationContext();
		String saved = getString(R.string.log_saved);
		String failed = getString(R.string.save_log_failed);
		Uri destination = data == null ? null : data.getData();
		LOG_WRITER.execute(() -> {
			String message = saved;
			try {
				if (snapshot == null || destination == null) {
					throw new IOException("Missing log snapshot or destination");
				}
				try (OutputStream output = context.getContentResolver().openOutputStream(destination, "wt")) {
					if (output == null) {
						throw new IOException("Could not open log destination");
					}
					Files.copy(snapshot.toPath(), output);
				}
			} catch (IOException | SecurityException error) {
				Log.w(TAG, "Could not save log", error);
				message = failed;
			} finally {
				deleteSnapshot(snapshot);
			}
			String result = message;
			context.getMainExecutor().execute(() -> Toast.makeText(context, result, Toast.LENGTH_LONG).show());
		});
	}

	private static void deleteSnapshot(File snapshot) {
		if (snapshot != null) {
			try {
				Files.deleteIfExists(snapshot.toPath());
			} catch (IOException error) {
				Log.w(TAG, "Could not delete the temporary log snapshot", error);
			}
		}
	}
}
