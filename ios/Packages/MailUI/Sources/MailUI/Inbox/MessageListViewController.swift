import MailCore
import SwiftUI
import UIKit

public enum ThreadListSwipeResult: Sendable {
  case toggleRead(ThreadRowID, markRead: Bool)
  case archive(ThreadRowID, nextTarget: ThreadRowID?)
  case delete(ThreadRowID, nextTarget: ThreadRowID?)
  case moveToInbox(ThreadRowID, nextTarget: ThreadRowID?)
}

@MainActor
public final class MessageListViewController: UIViewController, UICollectionViewDelegate {
  public enum Section: Hashable, Sendable {
    case main
  }

  public var swipeConfig: SwipeConfig = .default
  public var autoAdvanceDirection: AutoAdvanceDirection = .older
  public var currentFolder: FolderFlags = .inbox
  public var showFolderBadges: Bool = false

  public var onSelectThread: ((ThreadSummary) -> Void)?
  public var onToggleSelection: ((ThreadRowID) -> Void)?
  public var onSwipeAction: ((ThreadListSwipeResult) -> Void)?
  public var onRefresh: (() async -> Void)?

  public private(set) var collectionView: UICollectionView!
  private var dataSource: UICollectionViewDiffableDataSource<Section, ThreadRowID>!

  private var threadsByID: [ThreadRowID: ThreadSummary] = [:]
  private var renderedSelectedIDs: Set<ThreadRowID> = []
  private var renderedShowFolderBadges: Bool = false
  private var hasAppliedSnapshot: Bool = false
  private var lastOrderedIDs: [ThreadRowID] = []
  public private(set) var lastReconfiguredIDs: [ThreadRowID] = []

  private var refreshTask: Task<Void, Never>?

  public var currentSnapshotItemIdentifiers: [ThreadRowID] {
    dataSource?.snapshot().itemIdentifiers ?? []
  }

  public override func viewDidLoad() {
    super.viewDidLoad()
    configureCollectionView()
    configureDataSource()
  }

  private func configureCollectionView() {
    var listConfig = UICollectionLayoutListConfiguration(appearance: .plain)
    listConfig.showsSeparators = true
    listConfig.leadingSwipeActionsConfigurationProvider = { [weak self] indexPath in
      self?.makeLeadingSwipeActions(for: indexPath)
    }
    listConfig.trailingSwipeActionsConfigurationProvider = { [weak self] indexPath in
      self?.makeTrailingSwipeActions(for: indexPath)
    }

    let layout = UICollectionViewCompositionalLayout.list(using: listConfig)
    let cv = UICollectionView(frame: view.bounds, collectionViewLayout: layout)
    cv.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    cv.backgroundColor = .systemBackground
    cv.delegate = self

    let refreshControl = UIRefreshControl()
    refreshControl.addTarget(self, action: #selector(handlePullToRefresh), for: .valueChanged)
    cv.refreshControl = refreshControl

    view.addSubview(cv)
    self.collectionView = cv
  }

  private func configureDataSource() {
    let cellRegistration = UICollectionView.CellRegistration<ThreadListCell, ThreadRowID> {
      [weak self] cell, _, rowID in
      guard let self, let thread = self.threadsByID[rowID] else { return }
      let isSelected = self.renderedSelectedIDs.contains(rowID)
      cell.configure(
        with: thread,
        isSelected: isSelected,
        showFolderBadge: self.showFolderBadges
      )
      cell.onAvatarTap = { [weak self] in
        self?.onToggleSelection?(rowID)
      }
    }

    dataSource = UICollectionViewDiffableDataSource<Section, ThreadRowID>(
      collectionView: collectionView
    ) { collectionView, indexPath, rowID in
      collectionView.dequeueConfiguredReusableCell(
        using: cellRegistration,
        for: indexPath,
        item: rowID
      )
    }
  }

  /// Applies threads to the diffable data source using immutable `ThreadRowID` identifiers
  /// and `reconfigureItems` for in-place updates (unread, snippet, selection, folder badges).
  public func applyThreads(
    _ threads: [ThreadSummary],
    selectedIDs: Set<ThreadRowID>,
    animated: Bool = true
  ) {
    loadViewIfNeeded()

    var newIDs: [ThreadRowID] = []
    newIDs.reserveCapacity(threads.count)
    var newByID: [ThreadRowID: ThreadSummary] = [:]
    newByID.reserveCapacity(threads.count)

    for thread in threads {
      let id = thread.id
      if newByID[id] == nil {
        newByID[id] = thread
        newIDs.append(id)
      }
    }

    let badgesChanged = hasAppliedSnapshot && (showFolderBadges != renderedShowFolderBadges)
    let previousIDSet = Set(lastOrderedIDs)
    var changedIDs: [ThreadRowID] = []
    for id in newIDs where previousIDSet.contains(id) {
      let threadChanged = threadsByID[id] != newByID[id]
      let selectionChanged = renderedSelectedIDs.contains(id) != selectedIDs.contains(id)
      if badgesChanged || threadChanged || selectionChanged {
        changedIDs.append(id)
      }
    }

    if hasAppliedSnapshot
      && newIDs == lastOrderedIDs
      && changedIDs.isEmpty
      && showFolderBadges == renderedShowFolderBadges
    {
      lastReconfiguredIDs = []
      return
    }

    threadsByID = newByID
    renderedSelectedIDs = selectedIDs
    renderedShowFolderBadges = showFolderBadges
    lastOrderedIDs = newIDs
    lastReconfiguredIDs = changedIDs
    hasAppliedSnapshot = true

    var snapshot = NSDiffableDataSourceSnapshot<Section, ThreadRowID>()
    snapshot.appendSections([.main])
    snapshot.appendItems(newIDs, toSection: .main)
    if !changedIDs.isEmpty {
      snapshot.reconfigureItems(changedIDs)
    }

    dataSource.apply(snapshot, animatingDifferences: animated)
  }

  // MARK: - UICollectionViewDelegate

  public func collectionView(
    _ collectionView: UICollectionView,
    didSelectItemAt indexPath: IndexPath
  ) {
    collectionView.deselectItem(at: indexPath, animated: true)
    guard let rowID = dataSource.itemIdentifier(for: indexPath) else { return }

    if !renderedSelectedIDs.isEmpty {
      onToggleSelection?(rowID)
    } else if let thread = threadsByID[rowID] {
      onSelectThread?(thread)
    }
  }

  public func collectionView(
    _ collectionView: UICollectionView,
    contextMenuConfigurationForItemAt indexPath: IndexPath,
    point: CGPoint
  ) -> UIContextMenuConfiguration? {
    guard let rowID = dataSource.itemIdentifier(for: indexPath) else { return nil }
    return UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
      guard let self else { return nil }
      let isSelected = self.renderedSelectedIDs.contains(rowID)
      let toggleSelect = UIAction(
        title: isSelected ? "Deselect" : "Select",
        image: UIImage(systemName: isSelected ? "checkmark.circle.fill" : "checkmark.circle")
      ) { [weak self] _ in
        self?.onToggleSelection?(rowID)
      }
      return UIMenu(children: [toggleSelect])
    }
  }

  // MARK: - Swipe Actions

  private func makeLeadingSwipeActions(for indexPath: IndexPath) -> UISwipeActionsConfiguration? {
    guard let rowID = dataSource.itemIdentifier(for: indexPath),
      let thread = threadsByID[rowID]
    else {
      return nil
    }
    let action = makeContextualAction(for: swipeConfig.leading, rowID: rowID, thread: thread)
    let config = UISwipeActionsConfiguration(actions: [action])
    config.performsFirstActionWithFullSwipe = true
    return config
  }

  private func makeTrailingSwipeActions(for indexPath: IndexPath) -> UISwipeActionsConfiguration? {
    guard let rowID = dataSource.itemIdentifier(for: indexPath),
      let thread = threadsByID[rowID]
    else {
      return nil
    }

    var actions: [UIContextualAction] = []
    let canMoveToInbox =
      currentFolder == .archive
      || currentFolder == .trash
      || thread.folderFlags.contains(.archive)
      || thread.folderFlags.contains(.trash)

    if canMoveToInbox {
      let moveToInbox = UIContextualAction(
        style: .normal,
        title: "Inbox"
      ) { [weak self] _, _, completion in
        guard let self else {
          completion(false)
          return
        }
        let nextTarget = resolveAutoAdvanceTarget(
          currentIDs: self.lastOrderedIDs,
          removing: [rowID],
          direction: self.autoAdvanceDirection
        )
        self.onSwipeAction?(.moveToInbox(rowID, nextTarget: nextTarget))
        completion(true)
      }
      moveToInbox.backgroundColor = view.tintColor
      moveToInbox.image = UIImage(systemName: "tray.and.arrow.down")
      actions.append(moveToInbox)
    }

    for swipeAction in swipeConfig.trailing {
      if swipeAction == .archive
        && (currentFolder == .archive
          || (thread.folderFlags.contains(.archive) && !thread.folderFlags.contains(.inbox)))
      {
        continue
      }
      actions.append(makeContextualAction(for: swipeAction, rowID: rowID, thread: thread))
    }

    guard !actions.isEmpty else { return nil }
    let config = UISwipeActionsConfiguration(actions: actions)
    config.performsFirstActionWithFullSwipe = true
    return config
  }

  private func makeContextualAction(
    for swipeAction: SwipeAction,
    rowID: ThreadRowID,
    thread: ThreadSummary
  ) -> UIContextualAction {
    switch swipeAction {
    case .toggleRead:
      let markRead = thread.unreadCount > 0
      let action = UIContextualAction(
        style: .normal,
        title: markRead ? "Read" : "Unread"
      ) { [weak self] _, _, completion in
        self?.onSwipeAction?(.toggleRead(rowID, markRead: markRead))
        completion(true)
      }
      action.backgroundColor = .systemIndigo
      action.image = UIImage(systemName: markRead ? "envelope.open" : "envelope.badge")
      return action

    case .archive:
      let action = UIContextualAction(
        style: .normal,
        title: "Archive"
      ) { [weak self] _, _, completion in
        guard let self else {
          completion(false)
          return
        }
        let nextTarget = resolveAutoAdvanceTarget(
          currentIDs: self.lastOrderedIDs,
          removing: [rowID],
          direction: self.autoAdvanceDirection
        )
        self.onSwipeAction?(.archive(rowID, nextTarget: nextTarget))
        completion(true)
      }
      action.backgroundColor = .systemGreen
      action.image = UIImage(systemName: "archivebox")
      return action

    case .delete:
      let action = UIContextualAction(
        style: .normal,
        title: "Delete"
      ) { [weak self] _, _, completion in
        guard let self else {
          completion(false)
          return
        }
        let nextTarget = resolveAutoAdvanceTarget(
          currentIDs: self.lastOrderedIDs,
          removing: [rowID],
          direction: self.autoAdvanceDirection
        )
        self.onSwipeAction?(.delete(rowID, nextTarget: nextTarget))
        completion(true)
      }
      action.backgroundColor = .systemRed
      action.image = UIImage(systemName: "trash")
      return action
    }
  }

  // MARK: - Pull to Refresh

  @objc private func handlePullToRefresh() {
    refreshTask?.cancel()
    refreshTask = Task { [weak self] in
      guard let self else { return }
      await self.onRefresh?()
      self.collectionView.refreshControl?.endRefreshing()
    }
  }
}

// MARK: - Zero-Jump Cell with Fixed 40pt Avatar/Checkmark Slot

@MainActor
private final class ThreadListCell: UICollectionViewListCell {
  var onAvatarTap: (() -> Void)?

  private let avatarButton = UIButton(type: .custom)
  private let unreadDot = UIView()
  private let senderLabel = UILabel()
  private let trailingMetaStack = UIStackView()
  private let dateLabel = UILabel()
  private let attachmentIcon = UIImageView()
  private let folderBadgeLabel = UILabel()
  private let subjectLabel = UILabel()
  private let snippetLabel = UILabel()

  private var snippetHeightConstraint: NSLayoutConstraint?
  private var didSetupViews = false

  override init(frame: CGRect) {
    super.init(frame: frame)
    setupViews()
  }

  required init?(coder: NSCoder) {
    super.init(coder: coder)
    setupViews()
  }

  private func setupViews() {
    guard !didSetupViews else { return }
    didSetupViews = true

    avatarButton.translatesAutoresizingMaskIntoConstraints = false
    avatarButton.layer.cornerRadius = 20
    avatarButton.clipsToBounds = true
    avatarButton.titleLabel?.font = UIFontMetrics(forTextStyle: .subheadline).scaledFont(
      for: .systemFont(ofSize: 15, weight: .semibold)
    )
    avatarButton.titleLabel?.adjustsFontForContentSizeCategory = true
    avatarButton.addTarget(self, action: #selector(avatarTapped), for: .touchUpInside)

    unreadDot.translatesAutoresizingMaskIntoConstraints = false
    unreadDot.layer.cornerRadius = 4
    unreadDot.backgroundColor = .tintColor

    senderLabel.translatesAutoresizingMaskIntoConstraints = false
    senderLabel.font = .preferredFont(forTextStyle: .headline)
    senderLabel.adjustsFontForContentSizeCategory = true
    senderLabel.numberOfLines = 1
    senderLabel.lineBreakMode = .byTruncatingTail
    senderLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

    attachmentIcon.translatesAutoresizingMaskIntoConstraints = false
    attachmentIcon.image = UIImage(systemName: "paperclip")
    attachmentIcon.tintColor = .secondaryLabel
    attachmentIcon.contentMode = .scaleAspectFit
    attachmentIcon.setContentHuggingPriority(.required, for: .horizontal)

    folderBadgeLabel.translatesAutoresizingMaskIntoConstraints = false
    folderBadgeLabel.font = UIFontMetrics(forTextStyle: .caption2).scaledFont(
      for: .systemFont(ofSize: 11, weight: .medium)
    )
    folderBadgeLabel.adjustsFontForContentSizeCategory = true
    folderBadgeLabel.textColor = .secondaryLabel
    folderBadgeLabel.backgroundColor = .secondarySystemFill
    folderBadgeLabel.layer.cornerRadius = 4
    folderBadgeLabel.clipsToBounds = true
    folderBadgeLabel.textAlignment = .center
    folderBadgeLabel.setContentHuggingPriority(.required, for: .horizontal)
    folderBadgeLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

    dateLabel.translatesAutoresizingMaskIntoConstraints = false
    dateLabel.font = .preferredFont(forTextStyle: .caption1)
    dateLabel.adjustsFontForContentSizeCategory = true
    dateLabel.textColor = .secondaryLabel
    dateLabel.setContentHuggingPriority(.required, for: .horizontal)
    dateLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

    trailingMetaStack.translatesAutoresizingMaskIntoConstraints = false
    trailingMetaStack.axis = .horizontal
    trailingMetaStack.spacing = 4
    trailingMetaStack.alignment = .center
    trailingMetaStack.addArrangedSubview(attachmentIcon)
    trailingMetaStack.addArrangedSubview(folderBadgeLabel)
    trailingMetaStack.addArrangedSubview(dateLabel)
    trailingMetaStack.setContentHuggingPriority(.required, for: .horizontal)
    trailingMetaStack.setContentCompressionResistancePriority(.required, for: .horizontal)

    subjectLabel.translatesAutoresizingMaskIntoConstraints = false
    subjectLabel.font = .preferredFont(forTextStyle: .subheadline)
    subjectLabel.adjustsFontForContentSizeCategory = true
    subjectLabel.numberOfLines = 1
    subjectLabel.lineBreakMode = .byTruncatingTail

    snippetLabel.translatesAutoresizingMaskIntoConstraints = false
    snippetLabel.font = .preferredFont(forTextStyle: .subheadline)
    snippetLabel.adjustsFontForContentSizeCategory = true
    snippetLabel.textColor = .secondaryLabel
    snippetLabel.numberOfLines = 2
    snippetLabel.lineBreakMode = .byTruncatingTail

    contentView.addSubview(avatarButton)
    contentView.addSubview(unreadDot)
    contentView.addSubview(senderLabel)
    contentView.addSubview(trailingMetaStack)
    contentView.addSubview(subjectLabel)
    contentView.addSubview(snippetLabel)

    let twoLineSnippetHeight = ceil(snippetLabel.font.lineHeight * 2)
    let heightConstraint = snippetLabel.heightAnchor.constraint(
      equalToConstant: twoLineSnippetHeight
    )
    self.snippetHeightConstraint = heightConstraint
    let snippetBottom = snippetLabel.bottomAnchor.constraint(
      equalTo: contentView.bottomAnchor,
      constant: -10
    )
    snippetBottom.priority = UILayoutPriority(999)

    registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
      (cell: ThreadListCell, _) in
      cell.snippetHeightConstraint?.constant = ceil(cell.snippetLabel.font.lineHeight * 2)
    }

    NSLayoutConstraint.activate([
      // Fixed 40pt leading slot — never shifts horizontally on selection
      avatarButton.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
      avatarButton.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 12),
      avatarButton.widthAnchor.constraint(equalToConstant: 40),
      avatarButton.heightAnchor.constraint(equalToConstant: 40),

      unreadDot.widthAnchor.constraint(equalToConstant: 8),
      unreadDot.heightAnchor.constraint(equalToConstant: 8),
      unreadDot.leadingAnchor.constraint(equalTo: avatarButton.trailingAnchor, constant: 10),
      unreadDot.centerYAnchor.constraint(equalTo: senderLabel.centerYAnchor),

      senderLabel.leadingAnchor.constraint(equalTo: unreadDot.trailingAnchor, constant: 6),
      senderLabel.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 10),

      attachmentIcon.widthAnchor.constraint(equalToConstant: 14),
      attachmentIcon.heightAnchor.constraint(equalToConstant: 14),

      trailingMetaStack.leadingAnchor.constraint(
        greaterThanOrEqualTo: senderLabel.trailingAnchor,
        constant: 6
      ),
      trailingMetaStack.trailingAnchor.constraint(
        equalTo: contentView.trailingAnchor,
        constant: -16
      ),
      trailingMetaStack.centerYAnchor.constraint(equalTo: senderLabel.centerYAnchor),

      subjectLabel.leadingAnchor.constraint(equalTo: senderLabel.leadingAnchor),
      subjectLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
      subjectLabel.topAnchor.constraint(equalTo: senderLabel.bottomAnchor, constant: 2),

      snippetLabel.leadingAnchor.constraint(equalTo: senderLabel.leadingAnchor),
      snippetLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
      snippetLabel.topAnchor.constraint(equalTo: subjectLabel.bottomAnchor, constant: 2),
      heightConstraint,
      snippetBottom,
    ])
  }

  @objc private func avatarTapped() {
    onAvatarTap?()
  }

  func configure(
    with thread: ThreadSummary,
    isSelected: Bool,
    showFolderBadge: Bool
  ) {
    accessibilityIdentifier = "thread-row-\(thread.threadId)"
    avatarButton.accessibilityIdentifier = "thread-avatar-\(thread.threadId)"

    let isUnread = thread.unreadCount > 0
    unreadDot.isHidden = !isUnread

    let senderText = thread.sortSender.isEmpty ? "Unknown" : thread.sortSender
    senderLabel.text = senderText
    senderLabel.font = UIFontMetrics(forTextStyle: .headline).scaledFont(
      for: .systemFont(ofSize: 16, weight: isUnread ? .semibold : .regular)
    )

    subjectLabel.text = thread.subject.isEmpty ? "(No Subject)" : thread.subject
    subjectLabel.font = UIFontMetrics(forTextStyle: .subheadline).scaledFont(
      for: .systemFont(ofSize: 14, weight: isUnread ? .semibold : .regular)
    )

    snippetLabel.text = thread.snippet.isEmpty ? " " : thread.snippet
    attachmentIcon.isHidden = !thread.hasAttachments

    dateLabel.text = Self.formatRelativeDate(thread.lastMessageDate)

    if showFolderBadge, let badge = Self.folderBadgeText(for: thread.folderFlags) {
      folderBadgeLabel.text = " \(badge) "
      folderBadgeLabel.isHidden = false
    } else {
      folderBadgeLabel.text = nil
      folderBadgeLabel.isHidden = true
    }

    if isSelected {
      avatarButton.backgroundColor = .tintColor
      avatarButton.setTitle(nil, for: .normal)
      // `.tintColor` resolves against the button itself, so the checkmark carries its own white.
      avatarButton.setImage(
        UIImage(systemName: "checkmark")?.withTintColor(.white, renderingMode: .alwaysOriginal),
        for: .normal
      )
      contentView.backgroundColor = UIColor.tintColor.withAlphaComponent(0.08)
    } else {
      avatarButton.backgroundColor = .secondarySystemFill
      avatarButton.setImage(nil, for: .normal)
      let initial = String(senderText.prefix(1)).uppercased()
      avatarButton.setTitle(initial.isEmpty ? "?" : initial, for: .normal)
      avatarButton.setTitleColor(.label, for: .normal)
      contentView.backgroundColor = .clear
    }
  }

  private static func folderBadgeText(for flags: FolderFlags) -> String? {
    if flags.contains(.inbox) { return "Inbox" }
    if flags.contains(.archive) { return "Archive" }
    if flags.contains(.trash) { return "Trash" }
    if flags.contains(.sent) { return "Sent" }
    return nil
  }

  private static func formatRelativeDate(_ date: Date) -> String {
    if Calendar.current.isDateInToday(date) {
      return date.formatted(date: .omitted, time: .shortened)
    }
    if Calendar.current.isDateInYesterday(date) {
      return "Yesterday"
    }
    return date.formatted(date: .abbreviated, time: .omitted)
  }
}

// MARK: - UIViewControllerRepresentable Bridge

public struct MessageListViewRepresentable: UIViewControllerRepresentable {
  public let threads: [ThreadSummary]
  public let selectedIDs: Set<ThreadRowID>
  public let swipeConfig: SwipeConfig
  public let autoAdvanceDirection: AutoAdvanceDirection
  public let currentFolder: FolderFlags
  public let showFolderBadges: Bool
  public let onSelectThread: (ThreadSummary) -> Void
  public let onToggleSelection: (ThreadRowID) -> Void
  public let onSwipeAction: (ThreadListSwipeResult) -> Void
  public let onRefresh: () async -> Void

  public init(
    threads: [ThreadSummary],
    selectedIDs: Set<ThreadRowID>,
    swipeConfig: SwipeConfig,
    autoAdvanceDirection: AutoAdvanceDirection,
    currentFolder: FolderFlags,
    showFolderBadges: Bool,
    onSelectThread: @escaping (ThreadSummary) -> Void,
    onToggleSelection: @escaping (ThreadRowID) -> Void,
    onSwipeAction: @escaping (ThreadListSwipeResult) -> Void,
    onRefresh: @escaping () async -> Void
  ) {
    self.threads = threads
    self.selectedIDs = selectedIDs
    self.swipeConfig = swipeConfig
    self.autoAdvanceDirection = autoAdvanceDirection
    self.currentFolder = currentFolder
    self.showFolderBadges = showFolderBadges
    self.onSelectThread = onSelectThread
    self.onToggleSelection = onToggleSelection
    self.onSwipeAction = onSwipeAction
    self.onRefresh = onRefresh
  }

  public func makeUIViewController(context: Context) -> MessageListViewController {
    let controller = MessageListViewController()
    updateControllerProperties(controller)
    controller.applyThreads(threads, selectedIDs: selectedIDs, animated: false)
    return controller
  }

  public func updateUIViewController(
    _ uiViewController: MessageListViewController,
    context: Context
  ) {
    updateControllerProperties(uiViewController)
    uiViewController.applyThreads(threads, selectedIDs: selectedIDs, animated: true)
  }

  private func updateControllerProperties(_ controller: MessageListViewController) {
    controller.swipeConfig = swipeConfig
    controller.autoAdvanceDirection = autoAdvanceDirection
    controller.currentFolder = currentFolder
    controller.showFolderBadges = showFolderBadges
    controller.onSelectThread = onSelectThread
    controller.onToggleSelection = onToggleSelection
    controller.onSwipeAction = onSwipeAction
    controller.onRefresh = onRefresh
  }
}
