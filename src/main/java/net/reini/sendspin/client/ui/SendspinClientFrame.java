package net.reini.sendspin.client.ui;

import net.reini.sendspin.client.protocol.MetadataState;
import net.reini.sendspin.client.transport.SendspinClient;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Image;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import javax.imageio.ImageIO;
import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSlider;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
import javax.swing.border.EmptyBorder;

/**
 * Optional, minimal Swing GUI for the Sendspin client: displays the current {@code metadata@v1}
 * track information and {@code artwork@v1} album art (channel 0), and lets the operator control
 * the {@code player@v1} volume/mute state, mirroring the console output {@link SendspinClient}
 * already produces.
 *
 * <p>Registers itself as the client's {@link SendspinClient.StateListener}; all UI updates are
 * marshalled onto the Swing event-dispatch thread via {@link SwingUtilities#invokeLater}. Volume
 * slider/mute checkbox changes made by the operator are pushed back to the client via
 * {@link SendspinClient#setVolume(int)}/{@link SendspinClient#setMuted(boolean)}, which in turn
 * reports the new state to the server via {@code client/state}; a guard flag prevents those
 * server/client-driven state updates from re-triggering the listeners that would otherwise cause
 * feedback loops.
 */
public final class SendspinClientFrame extends JFrame implements SendspinClient.StateListener {

    private static final int ARTWORK_SIZE = 256;

    private final SendspinClient client;
    private final JLabel artworkLabel = new JLabel();
    private final JLabel titleLabel = new JLabel(" ", SwingConstants.CENTER);
    private final JLabel artistAlbumLabel = new JLabel(" ", SwingConstants.CENTER);
    private final JSlider volumeSlider = new JSlider(0, 100, 70);
    private final JCheckBox muteCheckBox = new JCheckBox("Mute");
    private volatile boolean applyingRemoteState;

    public SendspinClientFrame(SendspinClient client) {
        super("Sendspin Client");
        this.client = client;
        buildUi();
        client.setStateListener(this);
        applyPlayerState(client.volume(), client.muted());
    }

    private void buildUi() {
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);

        artworkLabel.setPreferredSize(new Dimension(ARTWORK_SIZE, ARTWORK_SIZE));
        artworkLabel.setHorizontalAlignment(SwingConstants.CENTER);
        artworkLabel.setBorder(BorderFactory.createEtchedBorder());

        JPanel metadataPanel = new JPanel(new BorderLayout());
        titleLabel.setFont(titleLabel.getFont().deriveFont(java.awt.Font.BOLD, 14f));
        metadataPanel.add(titleLabel, BorderLayout.NORTH);
        metadataPanel.add(artistAlbumLabel, BorderLayout.SOUTH);
        metadataPanel.setBorder(new EmptyBorder(8, 8, 8, 8));

        JPanel centerPanel = new JPanel(new BorderLayout());
        centerPanel.add(artworkLabel, BorderLayout.CENTER);
        centerPanel.add(metadataPanel, BorderLayout.SOUTH);
        centerPanel.setBorder(new EmptyBorder(12, 12, 12, 12));

        volumeSlider.setMajorTickSpacing(25);
        volumeSlider.setPaintTicks(true);
        volumeSlider.setPaintLabels(true);
        volumeSlider.addChangeListener(e -> {
            if (!applyingRemoteState && !volumeSlider.getValueIsAdjusting()) {
                client.setVolume(volumeSlider.getValue());
            }
        });

        muteCheckBox.addActionListener(e -> {
            if (!applyingRemoteState) {
                client.setMuted(muteCheckBox.isSelected());
            }
        });

        JPanel controlPanel = new JPanel(new BorderLayout());
        controlPanel.add(new JLabel("Volume"), BorderLayout.WEST);
        controlPanel.add(volumeSlider, BorderLayout.CENTER);
        JPanel mutePanel = new JPanel(new FlowLayout(FlowLayout.CENTER));
        mutePanel.add(muteCheckBox);
        controlPanel.add(mutePanel, BorderLayout.SOUTH);
        controlPanel.setBorder(new EmptyBorder(0, 12, 12, 12));

        getContentPane().add(centerPanel, BorderLayout.CENTER);
        getContentPane().add(controlPanel, BorderLayout.SOUTH);
        pack();
        setLocationRelativeTo(null);
    }

    @Override
    public void onMetadataChanged(MetadataState metadata) {
        SwingUtilities.invokeLater(() -> {
            titleLabel.setText(metadata.title() == null || metadata.title().isBlank()
                    ? "(unknown title)" : metadata.title());
            StringBuilder sb = new StringBuilder();
            if (metadata.artist() != null) {
                sb.append(metadata.artist());
            }
            if (metadata.album() != null) {
                sb.append(sb.length() > 0 ? " \u2013 " : "").append(metadata.album());
            }
            artistAlbumLabel.setText(sb.length() == 0 ? " " : sb.toString());
        });
    }

    @Override
    public void onArtworkChanged(int channel, byte[] imageData) {
        if (channel != 0) {
            return; // the GUI only displays the single channel the client requests
        }
        SwingUtilities.invokeLater(() -> {
            if (imageData == null || imageData.length == 0) {
                artworkLabel.setIcon(null);
                return;
            }
            try {
                BufferedImage image = ImageIO.read(new ByteArrayInputStream(imageData));
                if (image != null) {
                    Image scaled = image.getScaledInstance(ARTWORK_SIZE, ARTWORK_SIZE, Image.SCALE_SMOOTH);
                    artworkLabel.setIcon(new ImageIcon(scaled));
                }
            } catch (IOException e) {
                artworkLabel.setIcon(null);
            }
        });
    }

    @Override
    public void onPlayerStateChanged(int volume, boolean muted) {
        SwingUtilities.invokeLater(() -> applyPlayerState(volume, muted));
    }

    private void applyPlayerState(int volume, boolean muted) {
        applyingRemoteState = true;
        try {
            volumeSlider.setValue(volume);
            muteCheckBox.setSelected(muted);
        } finally {
            applyingRemoteState = false;
        }
    }
}
